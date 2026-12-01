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
    // Single-replica publish path: the default floored-majority quorum needs >=2 reachable peers, so this test deliberately exercises the constrained-peer configuration.
    let (mut node_a, handle_a) = P2PNode::new(NetworkConfig {
        dht_put_quorum: libp2p::kad::Quorum::One,
        ..test_config()
    })
    .await
    .unwrap();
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

// ---------------------------------------------------------------------------
// Stage 12: completion-carrying DHT put/get and confirmed CLI attach publish
// ---------------------------------------------------------------------------

/// With a valid `.dark` record and no reachable peers, the put query must
/// complete with an `Err` (quorum/replication failure), not hang and not
/// silently succeed — while the record is still present in the local store
/// (local validation passes). Ground: the failure is the quorum, not a local
/// type rejection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_dark_domain_put_requires_quorum() {
    let (mut node, handle) = P2PNode::new(test_config()).await.unwrap();
    node.start().await.unwrap();
    let run = tokio::spawn(async move {
        let _ = node.run().await;
    });

    // Fresh ML-DSA + ML-KEM keypairs; same construction as
    // test_dark_domain_key_derivation_parity (domain record + 0x01 prefix).
    let domain = "quorum-check.dark";
    let owner_id = PeerId::random();
    let mut rng = rand::thread_rng();
    let signing_keypair = qudag_crypto::ml_dsa::MlDsaKeyPair::generate(&mut rng).unwrap();
    let (kem_public, _kem_secret) = qudag_crypto::ml_kem::MlKem768::keygen().unwrap();
    let record = qudag_network::dark_resolver::DarkDomainRecord::new(
        &signing_keypair,
        kem_public.as_bytes().to_vec(),
        vec![NetworkAddress::new([127, 0, 0, 1], 8080)],
        None,
        3600,
        owner_id,
        vec![],
        domain.to_string(),
    )
    .unwrap();
    let key = DarkResolver::domain_to_dht_key(domain);
    let mut value = vec![qudag_network::dht_validation::DARK_DOMAIN_RECORD_PREFIX];
    value.extend_from_slice(&bincode::serialize(&record).unwrap());

    let result = tokio::time::timeout(
        Duration::from_secs(10),
        handle.dht_put(key.clone(), value),
    )
    .await;

    match result {
        Ok(Err(_)) => {}
        Ok(Ok(())) => {
            panic!("dht_put must fail with no reachable peers (quorum not met)")
        }
        Err(_) => panic!("dht_put did not complete within 10s with no reachable peers"),
    }

    // The record must be present in the local store: the put failure was a
    // quorum/replication failure, not a local type rejection.
    let local = handle.dht_get(key).await.unwrap();
    assert!(
        local.is_some(),
        "valid record must be present in the local store after the put"
    );

    run.abort();
}

/// A third node (C) peered only to node A registers; node B (peered to A)
/// resolves the record through the DHT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_third_node_registration_resolves() {
    // Spawn node B (the observer) and wait until it is listening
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

    // Spawn node A; A dials B (A and B are the shared pair, as in the
    // existing integration test)
    let (mut node_a, handle_a) = P2PNode::new(test_config()).await.unwrap();
    node_a.start().await.unwrap();
    let a_run = tokio::spawn(async move {
        let _ = node_a.run().await;
    });

    let a_peer_id = handle_a.local_peer_id().await;
    handle_a.dial(b_multiaddr.clone()).await.unwrap();
    assert!(
        wait_for_connection(&handle_a, b_peer_id, Duration::from_secs(10)).await,
        "node A never connected to node B"
    );
    handle_a
        .add_address(b_peer_id, b_multiaddr.clone())
        .await
        .unwrap();

    // The address of A, for C to dial
    let a_listeners = wait_for_listeners(&handle_a, Duration::from_secs(10)).await;
    let a_multiaddr = format!("{}/p2p/{}", a_listeners[0], a_peer_id)
        .parse::<libp2p::core::multiaddr::Multiaddr>()
        .unwrap();

    // Spawn node C, peered only to A
    let (mut node_c, handle_c) = P2PNode::new(test_config()).await.unwrap();
    node_c.start().await.unwrap();
    let c_run = tokio::spawn(async move {
        let _ = node_c.run().await;
    });
    handle_c.dial(a_multiaddr.clone()).await.unwrap();
    assert!(
        wait_for_connection(&handle_c, a_peer_id, Duration::from_secs(10)).await,
        "node C never connected to node A"
    );
    handle_c
        .add_address(a_peer_id, a_multiaddr.clone())
        .await
        .unwrap();
    // Make A reachable to B's routing table so B's lookup can target it
    // (best-effort; the identify exchange may lag the connection)
    handle_b
        .add_address(a_peer_id, a_multiaddr.clone())
        .await
        .unwrap();

    // C registers through its adapter (domain + peer-index puts both awaited)
    let resolver_c = DarkResolver::with_dht(Arc::new(P2PDhtAdapter::new(Arc::new(
        handle_c.clone(),
    ))));
    let owner_id = PeerId::random();
    let mut rng = rand::thread_rng();
    let dark_address = resolver_c
        .register_domain(
            Some("third-node"),
            vec![NetworkAddress::new([127, 0, 0, 1], 8080)],
            Some("third-node test".to_string()),
            3600,
            owner_id,
            vec![],
            &mut rng,
        )
        .unwrap();
    let domain = dark_address.domain;

    // B resolves through a fresh adapter-backed resolver (no local record)
    let resolver_b = DarkResolver::with_dht(Arc::new(P2PDhtAdapter::new(Arc::new(
        handle_b.clone(),
    ))));
    let deadline = Instant::now() + Duration::from_secs(10);
    let record = loop {
        match resolver_b.lookup_domain(&domain) {
            Ok(record) => break record,
            Err(_) => {
                assert!(
                    Instant::now() < deadline,
                    "node B never resolved the domain registered by node C"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };

    assert_eq!(record.owner_id, owner_id);
    assert_eq!(record.ttl, 3600);
    assert!(record.verify_signature().is_ok());

    a_run.abort();
    b_run.abort();
    c_run.abort();
}

/// One key derivation for the domain key and one for the peer-index key,
/// identical across the resolver write path, the resolver read path, and
/// the store validator.
#[test]
fn test_dark_domain_key_derivation_parity() {
    use qudag_network::dht_validation::{
        RecordValidator, ValidationError, ValidationMetrics, PEER_ID_INDEX_RECORD_PREFIX,
    };

    // Independent reimplementation of the shared derivation scheme
    fn independent_domain_key(domain: &str) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"dark_domain:");
        hasher.update(domain.as_bytes());
        hasher.finalize().as_bytes().to_vec()
    }

    fn independent_index_key(peer_id: &PeerId) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"dark_peer_index:");
        hasher.update(&bincode::serialize(peer_id).unwrap());
        hasher.finalize().as_bytes().to_vec()
    }

    let owner = PeerId::random();
    let domain = "parity-check.dark";

    // The resolver's write path (register_domain) and read path
    // (lookup_domain) both go through these two functions, so they must
    // match the independent scheme
    assert_eq!(
        DarkResolver::domain_to_dht_key(domain),
        independent_domain_key(domain)
    );
    assert_eq!(
        DarkResolver::peer_id_to_dht_key(&owner),
        independent_index_key(&owner)
    );
    // Deterministic
    assert_eq!(
        DarkResolver::domain_to_dht_key(domain),
        DarkResolver::domain_to_dht_key(domain)
    );

    // The store validator derives the same peer-index key for a record:
    // a record whose key equals the derived key is accepted; a record whose
    // key does not matches the derived key is rejected with IndexKeyMismatch.
    let mut rng = rand::thread_rng();
    let keypair = qudag_crypto::ml_dsa::MlDsaKeyPair::generate(&mut rng).unwrap();
    let index = qudag_network::dark_resolver::PeerIdIndexRecord::new(
        owner,
        domain.to_string(),
        &keypair,
    )
    .unwrap();
    let mut value = vec![PEER_ID_INDEX_RECORD_PREFIX];
    value.extend_from_slice(&bincode::serialize(&index).unwrap());

    let validator = RecordValidator::new(std::sync::Arc::new(ValidationMetrics::default()));
    let inner = libp2p::kad::store::MemoryStore::new(libp2p::PeerId::random());

    let good_key = libp2p::kad::RecordKey::new(&DarkResolver::peer_id_to_dht_key(&owner));
    let good = validator.validate(
        &libp2p::kad::Record::new(good_key.clone(), value.clone()),
        &inner,
    );
    assert!(
        good.is_ok(),
        "validator must accept the correctly derived key: {:?}",
        good
    );

    let wrong_key = libp2p::kad::RecordKey::new(&[0xaa; 32]);
    let err = validator
        .validate(&libp2p::kad::Record::new(wrong_key, value), &inner)
        .unwrap_err();
    assert!(
        matches!(err, ValidationError::IndexKeyMismatch),
        "expected IndexKeyMismatch, got {:?}",
        err
    );
}

// ---------------------------------------------------------------------------
// Stage 13: P1-3 fail-real publish — register reports failure when replicas reject
// -------------------------------------------------------------------------------

/// Two real nodes: A publishes, B (capped at 64 bytes for records) rejects
/// the record with RecordTooLarge, so the record never becomes retrievable
/// remotely and register must report failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_register_reports_failure_when_replica_rejects() {
    // Spawn node B (the rejecting replica) and wait until it is listening
    let (mut node_b, handle_b) = P2PNode::new(NetworkConfig {
        max_dht_record_size: 64,
        ..test_config()
    })
    .await
    .unwrap();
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
    // Single-replica publish path: the default floored-majority quorum needs >=2 reachable peers, so this test deliberately exercises the constrained-peer configuration.
    let (mut node_a, handle_a) = P2PNode::new(NetworkConfig {
        dht_put_quorum: libp2p::kad::Quorum::One,
        ..test_config()
    })
    .await
    .unwrap();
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
    let result = tokio::time::timeout(Duration::from_secs(15), async {
        resolver_a.register_domain(
            Some("rejected-publish"),
            vec![NetworkAddress::new([127, 0, 0, 1], 8080)],
            None,
            3600,
            owner_id,
            vec![],
            &mut rng,
        )
    })
    .await
    .expect("first register timed out");
    let err = result.expect_err("register must report failure when the replica rejects the record");
    assert!(
        err.to_string().contains("not retrievable"),
        "expected a not-retrievable failure, got: {err}"
    );

    // Positive control: node C (default record size) accepts the record, so a
    // second domain registered through A must succeed — proving replication and
    // the read-back path work when any replica accepts, so the first register's
    // Err is attributable to B's rejection rather than routing lag.
    let (mut node_c, handle_c) = P2PNode::new(test_config()).await.unwrap();
    node_c.start().await.unwrap();
    let c_run = tokio::spawn(async move {
        let _ = node_c.run().await;
    });
    let c_peer_id = handle_c.local_peer_id().await;
    let c_listeners = wait_for_listeners(&handle_c, Duration::from_secs(10)).await;
    let c_multiaddr = format!("{}/p2p/{}", c_listeners[0], c_peer_id)
        .parse::<libp2p::core::multiaddr::Multiaddr>()
        .unwrap();
    handle_a.dial(c_multiaddr.clone()).await.unwrap();
    assert!(
        wait_for_connection(&handle_a, c_peer_id, Duration::from_secs(10)).await,
        "node A never connected to node C"
    );
    handle_a
        .add_address(c_peer_id, c_multiaddr.clone())
        .await
        .unwrap();

    let owner_id2 = PeerId::random();
    let mut rng2 = rand::thread_rng();
    let result2 = tokio::time::timeout(Duration::from_secs(15), async {
        resolver_a.register_domain(
            Some("accepted-publish"),
            vec![NetworkAddress::new([127, 0, 0, 1], 8080)],
            None,
            3600,
            owner_id2,
            vec![],
            &mut rng2,
        )
    })
    .await
    .expect("second register timed out");
    result2.expect("register must succeed when a replica accepts the record");

    a_run.abort();
    b_run.abort();
    c_run.abort();
}
