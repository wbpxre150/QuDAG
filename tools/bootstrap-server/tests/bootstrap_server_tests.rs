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