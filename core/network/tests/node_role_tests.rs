//! Tests for the relay node role: PeerID prefix schemes and key generation.

use libp2p::identity::Keypair;
use qudag_network::node_role::{
    generate_testnet_relay_keypair, has_peerid_prefix, is_production_relay_peerid, is_relay_peerid,
    is_testnet_relay_peerid, PEERID_PREFIX_OFFSET, RELAY_PEERID_PREFIX, TESTNET_RELAY_PREFIX,
};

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
