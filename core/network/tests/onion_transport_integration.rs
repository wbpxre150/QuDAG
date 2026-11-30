//! Integration test (Stage 6): the live onion directory fed by the OnionKey
//! exchange and a 1-hop circuit over onion cells.
//!
//! Three in-process P2PNodes on localhost (mDNS off), connected explicitly.
//! On connect each node announces its ML-KEM-768 public key via
//! `QuDagRequest::OnionKey`, so every directory is populated with the other
//! peers. A 1-hop circuit A→B is built through the directory and the CREATED
//! response is observed on the actual cell event (not a sleep).

use std::time::{Duration, Instant};

use libp2p::core::multiaddr::Multiaddr;
use qudag_network::onion::CellCommand;
use qudag_network::p2p::{NetworkConfig, P2PHandle, P2PNode};

fn test_config() -> NetworkConfig {
    NetworkConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        enable_mdns: false,
        ..Default::default()
    }
}

async fn wait_for_listeners(handle: &P2PHandle, timeout: Duration) -> Vec<Multiaddr> {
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

async fn wait_for_connection(handle: &P2PHandle, peer_id: libp2p::PeerId, timeout: Duration) -> bool {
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

/// Wait until `handle`'s live directory contains exactly the expected node ids.
async fn wait_for_directory(handle: &P2PHandle, expected: &[libp2p::PeerId], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let ids = handle.directory_node_ids().await.unwrap();
        let ids_set: std::collections::HashSet<Vec<u8>> = ids.into_iter().collect();
        let expected_set: std::collections::HashSet<Vec<u8>> =
            expected.iter().map(|p| p.to_bytes()).collect();
        if ids_set == expected_set {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "directory never populated with expected peers within {:?} (got {} nodes)",
            timeout,
            ids_set.len()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait (bounded) for the CREATED cell event for `circuit_id` on `handle`.
async fn wait_for_created_event(handle: &P2PHandle, circuit_id: u64, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if Instant::now() >= deadline {
            return false;
        }
        match tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            handle.next_event(),
        )
        .await
        {
            Ok(Some(qudag_network::p2p::P2PEvent::OnionMessageReceived { cell, .. }))
                if cell.command == CellCommand::Created
                    && cell.circuit_id as u64 == circuit_id =>
            {
                return true;
            }
            Ok(Some(_)) => continue, // skip other events
            Ok(None) => return false, // channel closed
            Err(_) => return false,  // event channel timeout
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_onion_circuit_built_through_directory() {
    // Spawn node B (listener).
    let (mut node_b, handle_b) = P2PNode::new(test_config()).await.unwrap();
    node_b.start().await.unwrap();
    let b_run = tokio::spawn(async move {
        let _ = node_b.run().await;
    });

    // Spawn node C (listener).
    let (mut node_c, handle_c) = P2PNode::new(test_config()).await.unwrap();
    node_c.start().await.unwrap();
    let c_run = tokio::spawn(async move {
        let _ = node_c.run().await;
    });

    // Spawn node A (dialer).
    let (mut node_a, handle_a) = P2PNode::new(test_config()).await.unwrap();
    node_a.start().await.unwrap();
    let a_run = tokio::spawn(async move {
        let _ = node_a.run().await;
    });

    let a_peer_id = handle_a.local_peer_id().await;
    let b_peer_id = handle_b.local_peer_id().await;
    let c_peer_id = handle_c.local_peer_id().await;

    let b_listeners = wait_for_listeners(&handle_b, Duration::from_secs(10)).await;
    let b_multiaddr = format!("{}/p2p/{}", b_listeners[0], b_peer_id)
        .parse::<Multiaddr>()
        .unwrap();

    // Connect A→B first, then A→C, then B→C (B, C listeners already known).
    handle_a.dial(b_multiaddr).await.unwrap();
    assert!(
        wait_for_connection(&handle_a, b_peer_id, Duration::from_secs(10)).await,
        "node A never connected to node B"
    );

    let c_listeners = wait_for_listeners(&handle_c, Duration::from_secs(10)).await;
    let c_multiaddr = format!("{}/p2p/{}", c_listeners[0], c_peer_id)
        .parse::<Multiaddr>()
        .unwrap();

    handle_a.dial(c_multiaddr.clone()).await.unwrap();
    assert!(
        wait_for_connection(&handle_a, c_peer_id, Duration::from_secs(10)).await,
        "node A never connected to node C"
    );

    handle_b.dial(c_multiaddr).await.unwrap();
    assert!(
        wait_for_connection(&handle_b, c_peer_id, Duration::from_secs(10)).await,
        "node B never connected to node C"
    );

    let timeout = Duration::from_secs(15);

    // The OnionKey exchange populates every directory with the other two peers.
    wait_for_directory(&handle_a, &[b_peer_id, c_peer_id], timeout).await;
    wait_for_directory(&handle_b, &[a_peer_id, c_peer_id], timeout).await;
    wait_for_directory(&handle_c, &[a_peer_id, b_peer_id], timeout).await;

    // Build a 1-hop circuit on A through the live directory.
    let circuit_id = handle_a.build_onion_circuit(1).await.unwrap();

    // The actual CREATED cell event is observed on node A (not a sleep).
    assert!(
        wait_for_created_event(&handle_a, circuit_id, timeout).await,
        "no CREATED cell event observed for circuit {}",
        circuit_id
    );

    // The circuit is recorded with exactly one hop, which is node B
    // (the first-connected peer, selected oldest-seen-first).
    let hops = handle_a.circuit_hops(circuit_id).await.unwrap();
    assert_eq!(hops.len(), 1, "circuit must have exactly one hop");
    assert_eq!(
        hops[0],
        b_peer_id.to_bytes(),
        "1-hop circuit must go through node B"
    );

    // The circuit is active in the manager (state is only Active after build).
    // (Verified implicitly: building succeeded, which requires CREATED + activation.)
    b_run.abort();
    c_run.abort();
    a_run.abort();
}
