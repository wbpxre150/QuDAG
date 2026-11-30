//! Integration tests for the bootstrap server's HTTP endpoints.
//!
//! Exercises the real router: /bootstrap signing, /health JSON, cold-start
//! rule, count=N honoured, TTL from config, and JSON error bodies.

use std::sync::Arc;

use qudag_bootstrap_server::health_registry::HealthRegistry;
use qudag_bootstrap_server::server::{router, AppState, BootstrapResponse};
use qudag_bootstrap_server::signing::{verify_canonical_fields, CanonicalBootstrapFields};
use qudag_crypto::ml_dsa::MlDsaKeyPair;

/// Build an AppState with a fresh ML-DSA signing keypair and serve it on an
/// ephemeral port; return the base URL.
async fn spawn_server(ttl_seconds: u64) -> (String, Vec<u8>) {
    let mut rng = rand::thread_rng();
    let keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
    let public_key = keypair.public_key().to_vec();

    let state = Arc::new(AppState {
        health_registry: Arc::new(tokio::sync::RwLock::new(HealthRegistry::with_threshold(10))),
        server_peer_id: libp2p::PeerId::random(),
        server_multiaddrs: vec!["/ip4/127.0.0.1/tcp/18083".parse().unwrap()],
        signing_keypair: Arc::new(keypair),
        ttl_seconds,
    });

    let app = router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let url = format!("http://{}", addr);
    (url, public_key)
}

#[tokio::test]
async fn test_bootstrap_returns_signed_response() {
    let (url, expected_pk) = spawn_server(300).await;

    let response: BootstrapResponse = reqwest::get(format!("{}/bootstrap?count=2", url))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Signature verifies over the canonical fields with the advertised key
    let canonical = CanonicalBootstrapFields {
        bootstrap_peers: response.bootstrap_peers.clone(),
        server_multiaddrs: response.server_multiaddrs.clone(),
        peer_count_available: response.peer_count_available,
        server_peer_id: response.server_peer_id.clone(),
        timestamp: response.timestamp,
        ttl_seconds: response.ttl_seconds,
        bootstrap_mode: response.bootstrap_mode,
    };
    let signing_pk = hex::decode(&response.signing_public_key).unwrap();
    let signature = hex::decode(&response.signature).unwrap();
    verify_canonical_fields(&signing_pk, &canonical, &signature).unwrap();

    // Public key matches the keypair that signed
    assert_eq!(signing_pk, expected_pk);
}

#[tokio::test]
async fn test_cold_start_always_includes_server_multiaddrs() {
    let (url, _keypair) = spawn_server(300).await;

    let response: BootstrapResponse = reqwest::get(format!("{}/bootstrap", url))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Below threshold: server's own multiaddrs are always included
    assert!(response.bootstrap_mode, "expected bootstrap mode with zero peers");
    assert!(
        !response.server_multiaddrs.is_empty(),
        "cold start must always include server multiaddrs"
    );
    assert!(
        response.server_multiaddrs[0].contains("/p2p/"),
        "server multiaddr must carry a /p2p/ suffix"
    );
}

#[tokio::test]
async fn test_health_returns_json_body() {
    let (url, _keypair) = spawn_server(300).await;

    let body: serde_json::Value = reqwest::get(format!("{}/health", url))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(body["status"], "waiting_for_peers");
    assert_eq!(body["peer_count"], 0);
    assert_eq!(body["connected_peers"], 0);
    assert_eq!(body["healthy_peers"], 0);
    assert_eq!(body["bootstrap_mode"], true);
}

#[tokio::test]
async fn test_count_parameter_honoured_and_invalid_count_rejected() {
    let (url, _keypair) = spawn_server(300).await;

    // count=1 → 200, no peers to advertise (empty registry)
    let response: BootstrapResponse = reqwest::get(format!("{}/bootstrap?count=1", url))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(response.bootstrap_peers.is_empty());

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
    let (url, _keypair) = spawn_server(1234).await;

    let response: BootstrapResponse = reqwest::get(format!("{}/bootstrap", url))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(response.ttl_seconds, 1234);
}

#[tokio::test]
async fn test_signing_key_persistence_roundtrip() {
    // Key material persists across loads under --data-dir
    let dir = std::env::temp_dir().join(format!("bstest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let first = qudag_bootstrap_server::key_store::load_or_create_signing_keypair(&dir).unwrap();
    let first_pk = first.public_key().to_vec();

    let second = qudag_bootstrap_server::key_store::load_or_create_signing_keypair(&dir).unwrap();
    assert_eq!(first_pk, second.public_key());

    std::fs::remove_dir_all(&dir).unwrap();
}
