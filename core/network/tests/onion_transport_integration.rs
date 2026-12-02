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

/// Helper: wait (bounded) for an OnionMessageDelivered event on `handle`.
async fn wait_for_delivery(handle: &P2PHandle, timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    loop {
        match tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            handle.next_event(),
        )
        .await
        {
            Ok(Some(qudag_network::p2p::P2PEvent::OnionMessageDelivered { payload, .. })) => {
                return payload;
            }
            Ok(Some(_)) => continue, // skip other events
            Ok(None) => panic!("event channel closed (delivery never emitted)"),
            Err(_) => panic!("timeout waiting for OnionMessageDelivered"),
        }
    }
}

/// Helper: assert that no OnionMessageDelivered event arrives on `handle`
/// within the bounded window (the relay hop never observes the plaintext).
async fn assert_no_delivery(handle: &P2PHandle, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        match tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            handle.next_event(),
        )
        .await
        {
            Ok(Some(qudag_network::p2p::P2PEvent::OnionMessageDelivered { .. })) => {
                panic!("relay hop observed a plaintext delivery")
            }
            Ok(Some(_)) => continue, // skip other events
            Ok(None) => return,      // channel closed
            Err(_) => return,       // window elapsed
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_onion_message_through_relay_hop() {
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

    let b_peer_id = handle_b.local_peer_id().await;
    let c_peer_id = handle_c.local_peer_id().await;

    let b_listeners = wait_for_listeners(&handle_b, Duration::from_secs(10)).await;
    let b_multiaddr = format!("{}/p2p/{}", b_listeners[0], b_peer_id)
        .parse::<Multiaddr>()
        .unwrap();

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

    // OnionKey exchange populates every directory.
    let timeout_dirs = Duration::from_secs(15);
    wait_for_directory(
        &handle_a,
        &[b_peer_id, c_peer_id],
        timeout_dirs,
    )
    .await;

    // Build a 2-hop circuit A->B->C (oldest-seen first -> B is hop 0, C hop 1).
    let circuit_id = handle_a.build_onion_circuit(2).await.unwrap();

    let hops = handle_a.circuit_hops(circuit_id).await.unwrap();
    assert_eq!(hops.len(), 2, "circuit must have exactly two hops");
    assert_eq!(hops[0], b_peer_id.to_bytes(), "hop 0 must be node B");
    assert_eq!(hops[1], c_peer_id.to_bytes(), "hop 1 must be node C");

    // 4 KiB payload: must fragment into >= 3 cells.
    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let fragmenter = qudag_network::onion::MessageFragmenter::new();
    let plan = fragmenter.fragment_message(&payload).unwrap();
    assert!(
        plan.total_fragments >= 3,
        "4 KiB payload must fragment into >= 3 cells (got {})",
        plan.total_fragments
    );

    handle_a
        .send_onion_payload(circuit_id, payload.clone())
        .await
        .unwrap();

    // Node C (the exit) observes OnionMessageDelivered with the byte-identical payload.
    let delivered = wait_for_delivery(&handle_c, timeout).await;
    assert_eq!(
        delivered, payload,
        "exit node delivered a payload that does not match the sent 4 KiB payload"
    );

    // Node B (the relay hop) never observed the plaintext.
    assert_no_delivery(&handle_b, Duration::from_secs(2)).await;

    b_run.abort();
    c_run.abort();
    a_run.abort();
}

/// Three fully-interconnected in-process nodes (A dials B and C, B dials C),
/// with A's live onion directory populated by the OnionKey exchange. Dropping
/// the struct aborts the node tasks.
struct ThreeNodes {
    handle_a: P2PHandle,
    handle_c: P2PHandle,
    b_peer_id: libp2p::PeerId,
    c_peer_id: libp2p::PeerId,
    a_run: tokio::task::JoinHandle<()>,
    b_run: tokio::task::JoinHandle<()>,
    c_run: tokio::task::JoinHandle<()>,
}

impl Drop for ThreeNodes {
    fn drop(&mut self) {
        self.a_run.abort();
        self.b_run.abort();
        self.c_run.abort();
    }
}

async fn spawn_three_interconnected() -> ThreeNodes {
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

    let b_peer_id = handle_b.local_peer_id().await;
    let c_peer_id = handle_c.local_peer_id().await;

    let b_listeners = wait_for_listeners(&handle_b, Duration::from_secs(10)).await;
    let b_multiaddr = format!("{}/p2p/{}", b_listeners[0], b_peer_id)
        .parse::<Multiaddr>()
        .unwrap();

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

    // The OnionKey exchange populates A's directory with the other two peers.
    wait_for_directory(&handle_a, &[b_peer_id, c_peer_id], Duration::from_secs(15)).await;

    ThreeNodes {
        handle_a,
        handle_c,
        b_peer_id,
        c_peer_id,
        a_run,
        b_run,
        c_run,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_onion_circuit_to_destination() {
    let nodes = spawn_three_interconnected().await;

    // Build a circuit whose exit is C (B is the only non-target candidate in
    // A's directory, so it is the intermediate).
    let circuit_id = nodes
        .handle_a
        .build_onion_circuit_to_peer(nodes.c_peer_id, 2)
        .await
        .unwrap();

    let hops = nodes.handle_a.circuit_hops(circuit_id).await.unwrap();
    assert_eq!(hops.len(), 2, "circuit must have exactly two hops");
    assert_eq!(
        hops[0],
        nodes.b_peer_id.to_bytes(),
        "intermediate hop must be node B"
    );
    assert_eq!(
        hops[1],
        nodes.c_peer_id.to_bytes(),
        "final hop must be the target C"
    );

    // A payload sent on the circuit arrives at the exit (C) byte-identical.
    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    nodes
        .handle_a
        .send_onion_payload(circuit_id, payload.clone())
        .await
        .unwrap();

    let delivered = wait_for_delivery(&nodes.handle_c, Duration::from_secs(15)).await;
    assert_eq!(
        delivered, payload,
        "exit node delivered a payload that does not match the sent payload"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_build_circuit_to_peer_rejects_too_few_hops() {
    let (mut node_a, handle_a) = P2PNode::new(test_config()).await.unwrap();
    node_a.start().await.unwrap();
    let a_run = tokio::spawn(async move {
        let _ = node_a.run().await;
    });

    let err = handle_a
        .build_onion_circuit_to_peer(libp2p::PeerId::random(), 1)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("at least 2 hops"),
        "expected an 'at least 2 hops' error, got: {err}"
    );

    a_run.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_build_circuit_to_peer_excludes_target() {
    let nodes = spawn_three_interconnected().await;

    // Build a circuit whose exit is B. The target B is in A's directory and
    // would otherwise be a valid intermediate candidate; it must be excluded
    // from the intermediates, leaving C as the only hop.
    let circuit_id = nodes
        .handle_a
        .build_onion_circuit_to_peer(nodes.b_peer_id, 2)
        .await
        .unwrap();

    let hops = nodes.handle_a.circuit_hops(circuit_id).await.unwrap();
    assert_eq!(hops.len(), 2, "circuit must have exactly two hops");
    assert_eq!(
        hops[0],
        nodes.c_peer_id.to_bytes(),
        "intermediate hop must be C (target B excluded from intermediates)"
    );
    assert_eq!(
        hops[1],
        nodes.b_peer_id.to_bytes(),
        "final hop must be the target B"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_build_circuit_to_peer_missing_target() {
    let (mut node_a, handle_a) = P2PNode::new(test_config()).await.unwrap();
    node_a.start().await.unwrap();
    let a_run = tokio::spawn(async move {
        let _ = node_a.run().await;
    });

    // A peer that was never connected is absent from the onion directory.
    let err = handle_a
        .build_onion_circuit_to_peer(libp2p::PeerId::random(), 2)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("not in the onion directory"),
        "expected a 'not in the onion directory' error, got: {err}"
    );

    a_run.abort();
}
