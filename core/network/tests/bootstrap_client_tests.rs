//! Bootstrap client tests: ML-DSA signature verification, pinned-key matching,
//! and fail-closed behavior.
//!
//! The server is spun up in-process on an ephemeral port. Tests 1 and 3 use
//! the real `qudag-bootstrap-server` router so the client verifies responses
//! produced by the real signing path; test 2 hand-rolls the response so the
//! signature can be tampered deterministically.

use std::sync::Arc;
use std::time::Duration;

use qudag_bootstrap_server::health_registry::HealthRegistry;
use qudag_bootstrap_server::server::{router, AppState};
use qudag_bootstrap_server::signing::{sign_canonical_fields, CanonicalBootstrapFields};
use qudag_crypto::ml_dsa::MlDsaKeyPair;
use qudag_network::bootstrap::{fetch_bootstrap_peers, BootstrapClient};
use qudag_network::p2p::{NetworkConfig, P2PNode};

const TEST_ADDRS: &[&str] = &["/ip4/127.0.0.1/tcp/18083"];

/// Build an AppState and serve it on an ephemeral port; return the base URL.
async fn spawn_server(keypair: MlDsaKeyPair, multiaddrs: Vec<libp2p::Multiaddr>) -> String {
    let state = Arc::new(AppState {
        health_registry: Arc::new(tokio::sync::RwLock::new(HealthRegistry::with_threshold(10))),
        server_peer_id: libp2p::PeerId::random(),
        server_multiaddrs: multiaddrs,
        signing_keypair: Arc::new(keypair),
        ttl_seconds: 300,
    });
    let app = router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{}", addr)
}

fn test_multiaddrs() -> Vec<libp2p::Multiaddr> {
    TEST_ADDRS
        .iter()
        .map(|s| s.parse::<libp2p::Multiaddr>().unwrap())
        .collect()
}

#[tokio::test]
async fn test_accepts_valid_signed_response() {
    let mut rng = rand::thread_rng();
    let keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
    let pinned_pk = keypair.public_key().to_vec();

    let url = spawn_server(keypair, test_multiaddrs()).await;

    let client = BootstrapClient::new(vec![url], vec![pinned_pk], Duration::from_secs(10)).unwrap();
    let peers = client.get_bootstrap_peers(3).await.unwrap();

    // The server's own multiaddr is always advertised (cold-start fix)
    assert!(!peers.is_empty(), "expected at least the server's own multiaddr");
}

#[tokio::test]
async fn test_rejects_tampered_signature() {
    let mut rng = rand::thread_rng();
    let keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
    let pinned_pk = keypair.public_key().to_vec();

    // Hand-roll the signed response with the real signing scheme
    let canonical = CanonicalBootstrapFields {
        bootstrap_peers: vec![],
        server_multiaddrs: vec!["/ip4/127.0.0.1/tcp/18083/p2p/12D3KooWNqj3MG3FPKRzvH8H2ZeX1njBPRvdypJbqqqFdK9SNw99".to_string()],
        peer_count_available: 0,
        server_peer_id: "12D3KooWNqj3MG3FPKRzvH8H2ZeX1njBPRvdypJbqqqFdK9SNw99".to_string(),
        timestamp: 1_800_000_000,
        ttl_seconds: 300,
        bootstrap_mode: true,
    };
    let mut signature = sign_canonical_fields(&keypair, &canonical).unwrap();
    // Flip one bit of the signature to simulate tampering
    signature[0] ^= 0xFF;

    let body = serde_json::json!({
        "bootstrap_peers": canonical.bootstrap_peers,
        "server_multiaddrs": canonical.server_multiaddrs,
        "peer_count_available": canonical.peer_count_available,
        "server_peer_id": canonical.server_peer_id,
        "timestamp": canonical.timestamp,
        "ttl_seconds": canonical.ttl_seconds,
        "bootstrap_mode": canonical.bootstrap_mode,
        "signing_public_key": hex::encode(keypair.public_key()),
        "signature": hex::encode(signature),
    });

    let app = axum::Router::new().route(
        "/bootstrap",
        axum::routing::get(move || async move { axum::response::Json(body.clone()) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client =
        BootstrapClient::new(vec![format!("http://{}", addr)], vec![pinned_pk], Duration::from_secs(10))
            .unwrap();

    let err = client.get_bootstrap_peers(3).await.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("signature") || msg.contains("Verification") || msg.contains("verification"),
        "expected a signature verification error, got: {}",
        msg
    );
}

#[tokio::test]
async fn test_rejects_unpinned_signing_key() {
    let mut rng = rand::thread_rng();
    let server_keypair = MlDsaKeyPair::generate(&mut rng).unwrap();

    // A *different* key is pinned — the server must not answer for it
    let other_keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
    let pinned_pk = other_keypair.public_key().to_vec();

    let url = spawn_server(server_keypair, test_multiaddrs()).await;

    let client = BootstrapClient::new(vec![url], vec![pinned_pk], Duration::from_secs(10)).unwrap();
    let err = client.get_bootstrap_peers(3).await.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("unpinned") || msg.contains("pin"),
        "expected an unpinned-key error, got: {}",
        msg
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
    let err = fetch_bootstrap_peers(&servers, &[], Duration::from_secs(2), false, 3).await;
    assert!(err.is_err(), "expected fail-closed error, got: {:?}", err);

    // Dev opt-in (fail-open): start with an empty list
    let empty = fetch_bootstrap_peers(&servers, &[], Duration::from_secs(2), true, 3)
        .await;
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
        bootstrap_server_keys: vec![],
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
        bootstrap_server_keys: vec![],
        bootstrap_fail_open: true,
        ..Default::default()
    };
    let (mut node, _handle) = P2PNode::new(fail_open_config).await.unwrap();
    node.start().await.expect("fail-open start must succeed");
}

#[tokio::test]
async fn test_stale_bootstrap_response_rejected() {
    let mut rng = rand::thread_rng();
    let keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
    let pinned_pk = keypair.public_key().to_vec();

    // A correctly signed response whose timestamp is far outside its own TTL:
    // over plaintext HTTP an attacker could otherwise replay it forever.
    let canonical = CanonicalBootstrapFields {
        bootstrap_peers: vec![],
        server_multiaddrs: vec![
            "/ip4/127.0.0.1/tcp/18083/p2p/12D3KooWNqj3MG3FPKRzvH8H2ZeX1njBPRvdypJbqqqFdK9SNw99"
                .to_string(),
        ],
        peer_count_available: 0,
        server_peer_id: "12D3KooWNqj3MG3FPKRzvH8H2ZeX1njBPRvdypJbqqqFdK9SNw99".to_string(),
        timestamp: 1_700_000_000,
        ttl_seconds: 300,
        bootstrap_mode: true,
    };
    let signature = sign_canonical_fields(&keypair, &canonical).unwrap();

    let body = serde_json::json!({
        "bootstrap_peers": canonical.bootstrap_peers,
        "server_multiaddrs": canonical.server_multiaddrs,
        "peer_count_available": canonical.peer_count_available,
        "server_peer_id": canonical.server_peer_id,
        "timestamp": canonical.timestamp,
        "ttl_seconds": canonical.ttl_seconds,
        "bootstrap_mode": canonical.bootstrap_mode,
        "signing_public_key": hex::encode(keypair.public_key()),
        "signature": hex::encode(signature),
    });

    let app = axum::Router::new().route(
        "/bootstrap",
        axum::routing::get(move || async move { axum::response::Json(body.clone()) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client =
        BootstrapClient::new(vec![format!("http://{}", addr)], vec![pinned_pk], Duration::from_secs(10))
            .unwrap();

    let err = client.get_bootstrap_peers(3).await.unwrap_err();
    assert!(
        err.to_string().contains("stale"),
        "expected a stale-response rejection, got: {}",
        err
    );
}
