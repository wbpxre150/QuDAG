//! Stage 8: send-path and dark-registration robustness.
//!
//! - Contact-branch priming: a stored contact with addresses primes the
//!   onion directory (the target is dialed before the circuit is built), so
//!   a send succeeds even though kad has not connected A<->B.
//! - Idempotent `dark register`: a second in-process registration under the
//!   same identity reports `already = true`; a registration under a
//!   different identity key is rejected with `DomainKeyMismatch` and leaves
//!   the stored record untouched.

use std::sync::Arc;
use std::time::{Duration, Instant};

use libp2p::core::multiaddr::Multiaddr;
use qudag_messenger::contacts::Contact;
use qudag_messenger::identity::IdentityStore;
use qudag_messenger::rpc::MessengerRpc;
use qudag_messenger::state::MessengerState;
use qudag_messenger::MessengerError;
use qudag_network::p2p::{NetworkConfig, P2PHandle, P2PNode};

fn test_config() -> NetworkConfig {
    NetworkConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        enable_mdns: false,
        // Single-replica publish path: the default floored-majority quorum
        // needs >=2 reachable peers.
        dht_put_quorum: libp2p::kad::Quorum::One,
        ..Default::default()
    }
}

/// Spawn an in-process P2P node; returns the handle and the run task.
async fn spawn_node() -> (P2PHandle, tokio::task::JoinHandle<()>) {
    let (mut node, handle) = P2PNode::new(test_config()).await.unwrap();
    node.start().await.unwrap();
    let run = tokio::spawn(async move {
        let _ = node.run().await;
    });
    (handle, run)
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

/// Wait until `handle`'s live onion directory contains exactly `expected`.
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

/// A stored contact with addresses primes the directory: B is not
/// connected to A beforehand, so the send must dial B from the contact's
/// stored address before the circuit can be built.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_to_contact_primes_directory() {
    let (handle_a, a_run) = spawn_node().await;
    let (handle_r, r_run) = spawn_node().await;
    let (handle_b, b_run) = spawn_node().await;

    let r_peer_id = handle_r.local_peer_id().await;
    let b_peer_id = handle_b.local_peer_id().await;

    let r_listeners = wait_for_listeners(&handle_r, Duration::from_secs(10)).await;
    let r_multiaddr = format!("{}/p2p/{}", r_listeners[0], r_peer_id)
        .parse::<Multiaddr>()
        .unwrap();
    let b_listeners = wait_for_listeners(&handle_b, Duration::from_secs(10)).await;
    let b_multiaddr = format!("{}/p2p/{}", b_listeners[0], b_peer_id)
        .parse::<Multiaddr>()
        .unwrap();

    // A <-> R and R <-> B (the intermediate must reach the target for
    // EXTEND). A must NOT connect to B directly: priming does that.
    handle_a.dial(r_multiaddr).await.unwrap();
    assert!(
        wait_for_connection(&handle_a, r_peer_id, Duration::from_secs(10)).await,
        "node A never connected to node R"
    );
    handle_r.dial(b_multiaddr).await.unwrap();
    assert!(
        wait_for_connection(&handle_r, b_peer_id, Duration::from_secs(10)).await,
        "node R never connected to node B"
    );
    wait_for_directory(&handle_a, &[r_peer_id], Duration::from_secs(15)).await;

    // Identities + the stored contact (keys from B's identity, address from
    // B's listener).
    let a_dir = tempfile::tempdir().expect("a dir");
    let b_dir = tempfile::tempdir().expect("b dir");
    let state = MessengerState::new(Arc::new(handle_a.clone()), a_dir.path())
        .await
        .expect("messenger state");
    state
        .identity_info(Some("alice".into()))
        .await
        .expect("identity");
    let bob = IdentityStore::load_or_create(
        b_dir.path(),
        "bob",
        &b_peer_id.to_base58(),
    )
    .expect("bob identity");

    state
        .contacts()
        .add(Contact::new(
            "bob.dark".to_string(),
            "bob".to_string(),
            b_peer_id.to_base58(),
            bob.identity().signing_public_key.clone(),
            bob.identity().kem_public_key.clone(),
            vec![b_listeners[0].to_string()],
        ))
        .await
        .expect("add contact");

    // B is not in A's directory yet (only R).
    let ids = handle_a.directory_node_ids().await.unwrap();
    assert!(
        !ids.contains(&b_peer_id.to_bytes()),
        "B must not be in the directory before the send"
    );

    // The send primes B from the stored address and builds a 2-hop circuit
    // (R intermediate, B exit).
    let result = state
        .send_message("bob.dark", "hello")
        .await
        .expect("send to contact");
    assert_eq!(
        result.circuit_hops,
        vec![r_peer_id.to_base58(), b_peer_id.to_base58()]
    );

    a_run.abort();
    r_run.abort();
    b_run.abort();
}

/// A second in-process `dark register` under the same identity reports
/// `already = true` instead of failing with DomainExists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dark_register_is_idempotent() {
    let (handle_a, a_run) = spawn_node().await;
    let (handle_b, b_run) = spawn_node().await;

    let b_peer_id = handle_b.local_peer_id().await;
    let b_listeners = wait_for_listeners(&handle_b, Duration::from_secs(10)).await;
    let b_multiaddr = format!("{}/p2p/{}", b_listeners[0], b_peer_id)
        .parse::<Multiaddr>()
        .unwrap();
    handle_a.dial(b_multiaddr).await.unwrap();
    assert!(
        wait_for_connection(&handle_a, b_peer_id, Duration::from_secs(10)).await,
        "node A never connected to node B"
    );

    let a_dir = tempfile::tempdir().expect("a dir");
    let state = MessengerState::new(Arc::new(handle_a.clone()), a_dir.path())
        .await
        .expect("messenger state");
    state
        .identity_info(Some("alice".into()))
        .await
        .expect("identity");

    let (dark, already) = state.register_dark().await.expect("first register");
    assert_eq!(dark.domain, "alice.dark");
    assert!(!already, "first registration must be a fresh publish");

    // In-process re-registration under the same identity.
    let (dark2, already2) = state.register_dark().await.expect("second register");
    assert_eq!(dark2.domain, "alice.dark");
    assert!(already2, "second registration must report already-registered");

    a_run.abort();
    b_run.abort();
}

/// A domain registered under a different identity key cannot be rebinded
/// (the DHT record validator rejects different-key puts on every replica):
/// the error is distinct and the stored record is left untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dark_register_different_key_rejected() {
    let (handle_a, a_run) = spawn_node().await;
    let (handle_b, b_run) = spawn_node().await;

    let b_peer_id = handle_b.local_peer_id().await;
    let b_listeners = wait_for_listeners(&handle_b, Duration::from_secs(10)).await;
    let b_multiaddr = format!("{}/p2p/{}", b_listeners[0], b_peer_id)
        .parse::<Multiaddr>()
        .unwrap();
    handle_a.dial(b_multiaddr).await.unwrap();
    assert!(
        wait_for_connection(&handle_a, b_peer_id, Duration::from_secs(10)).await,
        "node A never connected to node B"
    );

    let a_dir = tempfile::tempdir().expect("a dir");
    let state = MessengerState::new(Arc::new(handle_a.clone()), a_dir.path())
        .await
        .expect("messenger state");
    state
        .identity_info(Some("alice".into()))
        .await
        .expect("identity");

    let (dark, already) = state.register_dark().await.expect("first register");
    assert!(!already);
    let first_key = state
        .identity()
        .expect("identity")
        .identity()
        .signing_public_key
        .clone();

    // Replace the persisted identity: new keys, same name/domain.
    std::fs::remove_file(a_dir.path().join("messenger").join("identity.json"))
        .expect("remove identity");
    let new_id = IdentityStore::load_or_create(
        a_dir.path(),
        "alice",
        &handle_a.local_peer_id().await.to_base58(),
    )
    .expect("recreate identity");
    assert_ne!(
        new_id.identity().signing_public_key,
        first_key,
        "recreated identity must have a different signing key"
    );
    state.set_identity(Arc::new(new_id));

    let err = state.register_dark().await.expect_err("different-key register must fail");
    assert!(
        matches!(err, MessengerError::DomainKeyMismatch { .. }),
        "unexpected error: {err}"
    );

    // The stored record is untouched: it still resolves under the old key.
    let record = state
        .resolver()
        .lookup_domain(&dark.domain)
        .expect("stored record");
    assert_eq!(record.signing_public_key, first_key);

    a_run.abort();
    b_run.abort();
}
