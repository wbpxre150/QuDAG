//! Integration test: a `.dark` domain registered on node A is resolvable on
//! node B through the DHT, with the owner signature verified on read, and a
//! tampered signature is rejected.

use std::sync::Arc;
use std::time::{Duration, Instant};

use qudag_network::dark_resolver::{DarkResolver, DarkResolverError};
use qudag_network::p2p::{NetworkConfig, P2PHandle, P2PNode};
use qudag_network::types::{NetworkAddress, PeerId};
use qudag_network::P2PDhtAdapter;

fn test_config() -> NetworkConfig {
    NetworkConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        enable_mdns: false,
        ..Default::default()
    }
}

/// Wait (bounded) until `handle` reports a connection to `peer_id`.
async fn wait_for_connection(
    handle: &P2PHandle,
    peer_id: libp2p::PeerId,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if handle.connected_peers().await.contains(&peer_id) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait (bounded) until the node's listeners are known.
async fn wait_for_listeners(handle: &P2PHandle, timeout: Duration) -> Vec<libp2p::core::multiaddr::Multiaddr> {
    let deadline = Instant::now() + timeout;
    loop {
        let listeners = handle.listeners().await;
        if !listeners.is_empty() {
            return listeners;
        }
        assert!(
            Instant::now() < deadline,
            "node did not report any listeners within {:?}",
            timeout
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_dark_domain_resolves_across_nodes() {
    // Spawn node B and wait until it is listening
    let (mut node_b, handle_b) = P2PNode::new(test_config()).await.unwrap();
    node_b.start().await.unwrap();
    let b_run = tokio::spawn(async move {
        let _ = node_b.run().await;
    });

    let b_peer_id = handle_b.local_peer_id().await;
    let b_listeners = wait_for_listeners(&handle_b, Duration::from_secs(10)).await;
    let b_multiaddr = format!("{}/p2p/{}", b_listeners[0], b_peer_id)
        .parse::<libp2p::core::multiaddr::Multiaddr>()
        .unwrap();

    // Spawn node A; A dials B
    let (mut node_a, handle_a) = P2PNode::new(test_config()).await.unwrap();
    node_a.start().await.unwrap();
    let a_run = tokio::spawn(async move {
        let _ = node_a.run().await;
    });

    handle_a.dial(b_multiaddr.clone()).await.unwrap();
    assert!(
        wait_for_connection(&handle_a, b_peer_id, Duration::from_secs(10)).await,
        "node A never connected to node B"
    );

    // Make B visible to A's routing table so the DHT queries can target it
    // (best-effort; the identify exchange may lag the connection)
    handle_a
        .add_address(b_peer_id, b_multiaddr.clone())
        .await
        .unwrap();

    // Register on A through the adapter
    let resolver_a = DarkResolver::with_dht(Arc::new(P2PDhtAdapter::new(Arc::new(
        handle_a.clone(),
    ))));
    let owner_id = PeerId::random();
    let mut rng = rand::thread_rng();
    let dark_address = resolver_a
        .register_domain(
            Some("crossnode"),
            vec![NetworkAddress::new([127, 0, 0, 1], 8080)],
            Some("cross-node test".to_string()),
            3600,
            owner_id,
            vec![],
            &mut rng,
        )
        .unwrap();
    let domain = dark_address.domain;

    // Resolve on B through a fresh adapter-backed resolver
    let resolver_b = DarkResolver::with_dht(Arc::new(P2PDhtAdapter::new(Arc::new(
        handle_b.clone(),
    ))));
    let record = resolver_b.lookup_domain(&domain).unwrap();

    // The record carries the verified owner signature (lookup verifies before
    // returning), the owner matches, and the owner record is returned
    assert_eq!(record.owner_id, owner_id);
    assert_eq!(record.ttl, 3600);
    assert!(record.verify_signature().is_ok());

    // A tampered signature must be rejected with InvalidSignature
    let mut tampered = record.clone();
    tampered.signature.push(0x00);
    let err = resolver_b.update_domain(&domain, tampered).unwrap_err();
    assert!(
        matches!(err, DarkResolverError::InvalidSignature),
        "expected InvalidSignature, got {:?}",
        err
    );

    // Sanity: the untouched record still resolves
    let record_after = resolver_b.lookup_domain(&domain).unwrap();
    assert!(record_after.verify_signature().is_ok());

    a_run.abort();
    b_run.abort();
}
