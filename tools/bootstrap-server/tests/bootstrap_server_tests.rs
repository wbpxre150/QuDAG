//! Integration tests for the bootstrap server's HTTP endpoints.
//!
//! Exercises the real router: the unsigned {peers,count,ttl_seconds} contract
//! on / and /bootstrap, /health JSON, count=N honoured, TTL from config, and
//! JSON error bodies.

use std::sync::Arc;

use qudag_bootstrap_server::health_registry::HealthRegistry;
use qudag_bootstrap_server::server::{router, AppState};

/// Build an AppState with a random peer ID and an empty registry, and serve it
/// on an ephemeral port; return the base URL and the registry handle.
async fn spawn_server(
    ttl_seconds: u64,
) -> (String, Arc<tokio::sync::RwLock<HealthRegistry>>) {
    let (url, registry, _) = spawn_server_with_own_addr(ttl_seconds, None).await;
    (url, registry)
}

/// Same as `spawn_server`, but with an optional own advertised address; also
/// returns the server peer ID so tests can build matching multiaddrs.
async fn spawn_server_with_own_addr(
    ttl_seconds: u64,
    own_advertised_addr: Option<libp2p::Multiaddr>,
) -> (String, Arc<tokio::sync::RwLock<HealthRegistry>>, libp2p::PeerId) {
    let registry = Arc::new(tokio::sync::RwLock::new(HealthRegistry::with_threshold(10)));
    let server_peer_id = libp2p::PeerId::random();

    let state = Arc::new(AppState {
        health_registry: registry.clone(),
        server_peer_id,
        own_advertised_addr: Arc::new(tokio::sync::RwLock::new(own_advertised_addr)),
        ttl_seconds,
    });

    let app = router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{}", addr), registry, server_peer_id)
}

/// Sorted JSON object keys of a response body.
async fn sorted_keys(url: &str) -> Vec<String> {
    let body: serde_json::Value = reqwest::get(url).await.unwrap().json().await.unwrap();
    let mut keys: Vec<String> = body.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    keys
}

#[tokio::test]
async fn test_bootstrap_response_exact_key_set_on_both_routes() {
    let (url, _registry) = spawn_server(300).await;

    for route in ["/", "/bootstrap"] {
        let keys = sorted_keys(&format!("{}{}", url, route)).await;
        assert_eq!(
            keys,
            vec!["count", "peers", "ttl_seconds"],
            "unexpected key set at {}",
            route
        );
    }
}

#[tokio::test]
async fn test_empty_directory_returns_200_with_empty_peers() {
    let (url, _registry) = spawn_server(300).await;

    let response = reqwest::get(format!("{}/bootstrap", url)).await.unwrap();
    assert_eq!(response.status(), 200);

    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["peers"], serde_json::json!([]));
    assert_eq!(body["count"], 0);
    assert_eq!(body["ttl_seconds"], 300);
}

#[tokio::test]
async fn test_count_parameter_honoured_and_invalid_count_rejected() {
    let (url, registry) = spawn_server(300).await;

    // Seed 3 connected peers (bootstrap mode returns all connected, capped)
    {
        let mut reg = registry.write().await;
        for i in 0..3 {
            let addr: libp2p::Multiaddr = format!("/ip4/127.0.0.1/tcp/{}", 18080 + i)
                .parse()
                .unwrap();
            reg.add_peer(libp2p::PeerId::random(), addr);
        }
    }

    // count=1 → 200 with exactly one peer
    let body: serde_json::Value = reqwest::get(format!("{}/bootstrap?count=1", url))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["peers"].as_array().unwrap().len(), 1);
    assert_eq!(body["count"], 1);

    // count=abc → JSON error body, not an empty 500
    let response = reqwest::get(format!("{}/bootstrap?count=abc", url))
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["error"], "invalid_count");
    assert!(body["message"].is_string());
}

#[tokio::test]
async fn test_ttl_comes_from_config() {
    let (url, _registry) = spawn_server(1234).await;

    let body: serde_json::Value = reqwest::get(format!("{}/bootstrap", url))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(body["ttl_seconds"], 1234);
}

#[tokio::test]
async fn test_health_returns_json_body() {
    let (url, _registry) = spawn_server(300).await;

    let response = reqwest::get(format!("{}/health", url)).await.unwrap();
    assert_eq!(response.status(), 200);

    let body: serde_json::Value = response.json().await.unwrap();

    let mut keys: Vec<String> = body.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, vec!["connected_peers", "peer_count", "status"]);
    assert_eq!(body["status"], "waiting_for_peers");
    assert_eq!(body["peer_count"], 0);
    assert_eq!(body["connected_peers"], 0);
}

#[test]
fn test_p2p_keypair_persistence_roundtrip() {
    // Key material persists across loads under --data-dir
    let dir = std::env::temp_dir().join(format!("bstest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let first = qudag_bootstrap_server::key_store::load_or_create_p2p_keypair(&dir).unwrap();
    let first_id = libp2p::PeerId::from(first.public());

    let second = qudag_bootstrap_server::key_store::load_or_create_p2p_keypair(&dir).unwrap();
    let second_id = libp2p::PeerId::from(second.public());

    assert_eq!(first_id, second_id);

    std::fs::remove_dir_all(&dir).unwrap();
}
#[test]
fn test_peer_selection_is_random() {
    // Registry with >=3 connected synthetic peers; sampling the full count
    // repeatedly must produce >=2 distinct orderings.
    let mut registry = HealthRegistry::with_threshold(10);
    let self_id = libp2p::PeerId::random();

    let peer_count = 4;
    for i in 0..peer_count {
        let addr: libp2p::Multiaddr = format!("/ip4/127.0.0.1/tcp/{}", 19000 + i)
            .parse()
            .unwrap();
        registry.add_peer(libp2p::PeerId::random(), addr);
    }

    let mut orderings: std::collections::HashSet<Vec<String>> = std::collections::HashSet::new();
    for _ in 0..30 {
        let sample = registry.get_random_healthy_peers(peer_count, self_id);
        assert_eq!(sample.len(), peer_count);
        orderings.insert(sample.iter().map(|a| a.to_string()).collect());
    }

    assert!(
        orderings.len() >= 2,
        "expected >=2 distinct orderings over 30 full-count samples, got {}",
        orderings.len()
    );
}

#[test]
fn test_advertise_host_helper() {
    let peer_id = libp2p::PeerId::random();

    // IPv4 literal -> /ip4/<ip>/tcp/<port>/p2p/<id>
    let addr = qudag_bootstrap_server::dht_manager::build_advertise_multiaddr(
        "127.0.0.1",
        14001,
        peer_id,
    )
    .unwrap();
    let expected: libp2p::Multiaddr =
        format!("/ip4/127.0.0.1/tcp/14001/p2p/{}", peer_id).parse().unwrap();
    assert_eq!(addr, expected);

    // IPv6 literal -> /ip6/<ip>/tcp/<port>/p2p/<id>
    let addr =
        qudag_bootstrap_server::dht_manager::build_advertise_multiaddr("::1", 14001, peer_id)
            .unwrap();
    let expected: libp2p::Multiaddr =
        format!("/ip6/::1/tcp/14001/p2p/{}", peer_id).parse().unwrap();
    assert_eq!(addr, expected);

    // DNS name -> /dns4/<name>/tcp/<port>/p2p/<id>
    let addr = qudag_bootstrap_server::dht_manager::build_advertise_multiaddr(
        "bootstrap.example.com",
        14001,
        peer_id,
    )
    .unwrap();
    let expected: libp2p::Multiaddr = format!(
        "/dns4/bootstrap.example.com/tcp/14001/p2p/{}",
        peer_id
    )
    .parse()
    .unwrap();
    assert_eq!(addr, expected);

    // Unspecified addresses are rejected
    assert!(
        qudag_bootstrap_server::dht_manager::build_advertise_multiaddr("0.0.0.0", 14001, peer_id)
            .is_err()
    );
    assert!(
        qudag_bootstrap_server::dht_manager::build_advertise_multiaddr("::", 14001, peer_id)
            .is_err()
    );
}

#[tokio::test]
async fn test_own_advertised_addr_appears_once_and_dedups() {
    // A distinct peer id whose registry entry renders to the exact same
    // string as the own advertised address: the handler must dedup it, so
    // the address appears exactly once.
    let listed_peer_id = libp2p::PeerId::random();
    let own: libp2p::Multiaddr =
        format!("/ip4/127.0.0.1/tcp/14001/p2p/{}", listed_peer_id)
            .parse()
            .unwrap();

    let (url, registry, _server_peer_id) =
        spawn_server_with_own_addr(300, Some(own.clone())).await;

    // A registry entry pointing at the same address (same base + peer id);
    // the sampler appends /p2p/<listed_peer_id>, yielding an identical
    // string that the handler's dedup must collapse.
    {
        let mut reg = registry.write().await;
        reg.add_peer(listed_peer_id, "/ip4/127.0.0.1/tcp/14001".parse().unwrap());
    }

    let body: serde_json::Value = reqwest::get(format!("{}/bootstrap?count=5", url))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let peers = body["peers"].as_array().unwrap();
    let own_str = own.to_string();
    let occurrences = peers
        .iter()
        .filter(|p| p.as_str() == Some(own_str.as_str()))
        .count();
    assert_eq!(
        occurrences, 1,
        "own advertised address must appear exactly once, peers = {:?}",
        peers
    );
}