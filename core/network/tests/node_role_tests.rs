//! Tests for the relay node role: PeerID prefix schemes and key generation.

use libp2p::identity::Keypair;
use qudag_network::node_role::{
    generate_testnet_relay_keypair, has_peerid_prefix, is_production_relay_peerid, is_relay_peerid,
    is_testnet_relay_peerid, NodeRole, PEERID_PREFIX_OFFSET, RELAY_PEERID_PREFIX,
    TESTNET_RELAY_PREFIX,
};
use qudag_network::p2p::{NetworkConfig, P2PNode};
use qudag_network::relay_service::node_keypair_path;

#[test]
fn testnet_relay_keypair_matches_relay_and_testnet_predicates() {
    let keypair = generate_testnet_relay_keypair();
    let peer_id = keypair.public().to_peer_id();

    assert!(
        is_relay_peerid(&peer_id),
        "testnet relay keypair must match is_relay_peerid: {}",
        peer_id
    );
    assert!(
        is_testnet_relay_peerid(&peer_id),
        "testnet relay keypair must match is_testnet_relay_peerid: {}",
        peer_id
    );
    assert!(
        !is_production_relay_peerid(&peer_id),
        "a 1-byte 'R' prefix is not the 2-byte 'RL' production prefix: {}",
        peer_id
    );
}

#[test]
fn client_keypair_matches_no_relay_prefix() {
    // A random client keypair can match the 1-byte "R" prefix by chance
    // (~1/256); regenerate until clean so the assertions are deterministic.
    let keypair = loop {
        let candidate = Keypair::generate_ed25519();
        if !is_relay_peerid(&candidate.public().to_peer_id()) {
            break candidate;
        }
    };
    let peer_id = keypair.public().to_peer_id();

    assert!(!is_relay_peerid(&peer_id), "client keypair matched a relay prefix: {}", peer_id);
    assert!(!is_production_relay_peerid(&peer_id));
    assert!(!is_testnet_relay_peerid(&peer_id));
}

#[test]
fn production_prefix_matcher_on_synthetic_bytes() {
    // 38-byte Ed25519 PeerID encoding: 6-byte header + 32-byte public key.
    // These synthetic encodings exercise the matcher directly, without
    // running the ~65K-attempt production vanity loop.
    let mut prod = [0u8; 38];
    prod[PEERID_PREFIX_OFFSET..PEERID_PREFIX_OFFSET + 2].copy_from_slice(&RELAY_PEERID_PREFIX);
    assert!(
        has_peerid_prefix(&prod, &RELAY_PEERID_PREFIX),
        "'RL' at offset 6 must match the production prefix"
    );
    assert!(
        has_peerid_prefix(&prod, &TESTNET_RELAY_PREFIX),
        "'RL' at offset 6 also carries the 1-byte 'R' prefix"
    );

    // "R" followed by a non-"L" byte: testnet only, not production.
    let mut testnet = [0u8; 38];
    testnet[PEERID_PREFIX_OFFSET..PEERID_PREFIX_OFFSET + 2].copy_from_slice(&[0x52, 0x00]);
    assert!(!has_peerid_prefix(&testnet, &RELAY_PEERID_PREFIX));
    assert!(has_peerid_prefix(&testnet, &TESTNET_RELAY_PREFIX));

    // A key-data window that does not start with "R" matches neither.
    let mut other = [0u8; 38];
    other[PEERID_PREFIX_OFFSET..PEERID_PREFIX_OFFSET + 2].copy_from_slice(&[0x00, 0x4C]);
    assert!(!has_peerid_prefix(&other, &RELAY_PEERID_PREFIX));
    assert!(!has_peerid_prefix(&other, &TESTNET_RELAY_PREFIX));

    // Encodings too short to contain the key data never match.
    assert!(!has_peerid_prefix(&[0x52, 0x4C], &RELAY_PEERID_PREFIX));
    assert!(!has_peerid_prefix(&[0x00u8; 6], &TESTNET_RELAY_PREFIX));
}

/// Copy of the `unique_temp_dir` helper in relay_service_tests.rs /
/// node_identity_tests.rs (there is no shared test-util crate).
fn unique_temp_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qudag-node-role-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn relay_config(dir: &std::path::Path, testnet: bool) -> NetworkConfig {
    NetworkConfig {
        data_dir: Some(dir.to_path_buf()),
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        enable_mdns: false,
        node_role: NodeRole::Relay,
        testnet,
        ..Default::default()
    }
}

/// Build a node against `config`, serve `local_peer_id()` from the run loop,
/// then tear the run task down (dropping the node).
async fn build_and_read_peer_id(config: NetworkConfig) -> libp2p::PeerId {
    let (mut node, handle) = P2PNode::new(config).await.unwrap();
    node.start().await.unwrap();
    let run = tokio::spawn(async move {
        let _ = node.run().await;
    });
    let peer_id = tokio::time::timeout(std::time::Duration::from_secs(10), handle.local_peer_id())
        .await
        .expect("local_peer_id timed out");
    run.abort();
    peer_id
}

/// A data dir first started as a client (non-prefixed node_keypair.bin) must
/// not silently become a relay: `P2PNode::new` fails loudly, naming the
/// keypair file and suggesting a fresh --data-dir.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_existing_client_keypair_relay_role_conflicts() {
    let dir = unique_temp_dir();
    // A client keypair (no relay prefix); a random key can match the 1-byte
    // "R" prefix by chance (~1/256), so regenerate until clean.
    let keypair = loop {
        let candidate = Keypair::generate_ed25519();
        if !is_relay_peerid(&candidate.public().to_peer_id()) {
            break candidate;
        }
    };
    std::fs::write(
        node_keypair_path(&dir),
        keypair.to_protobuf_encoding().unwrap(),
    )
    .unwrap();

    let err = match P2PNode::new(relay_config(&dir, true)).await {
        Ok(_) => panic!("expected relay role conflict error, got Ok"),
        Err(e) => e,
    };
    let msg = err.to_string();
    assert!(
        msg.contains("node_keypair.bin"),
        "error must name the keypair file, got: {msg}"
    );
    assert!(
        msg.contains("--data-dir"),
        "error must suggest a fresh --data-dir, got: {msg}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A fresh data dir started with `--relay --testnet` gets a 1-byte "R"
/// prefixed PeerID (identity stability: the prefix is persisted with the key).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_fresh_data_dir_relay_testnet_prefixed_peerid() {
    let dir = unique_temp_dir();
    let peer_id = build_and_read_peer_id(relay_config(&dir, true)).await;
    assert!(
        is_testnet_relay_peerid(&peer_id),
        "fresh testnet relay must get a 1-byte 'R' prefixed PeerID: {peer_id}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
