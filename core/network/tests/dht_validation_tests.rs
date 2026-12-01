//! Store-level validation tests for the `ValidatingRecordStore`.
//!
//! Each test exercises the store directly (insert a record, then assert the
//! rejection or retention of the record).

use std::time::{Duration, Instant};

use qudag_crypto::ml_dsa::MlDsaKeyPair;
use qudag_crypto::ml_kem::MlKem768;
use qudag_network::dark_resolver::{
    DarkDomainRecord, DarkDomainRemovalRecord, DarkResolver, PeerIdIndexRecord,
};
use qudag_network::dht_validation::{
    DARK_DOMAIN_RECORD_PREFIX, PEER_ID_INDEX_RECORD_PREFIX, TOMBSTONE_RECORD_PREFIX,
    ValidatingRecordStore, ValidationConfig,
};
use qudag_network::p2p::{NetworkConfig, P2PHandle, P2PNode};
use qudag_network::types::{NetworkAddress, PeerId};
use libp2p::kad::{ProviderRecord, Record, RecordKey};
use libp2p::kad::store::RecordStore;
use libp2p::multiaddr::Multiaddr;

fn make_store(max_record_size: usize) -> ValidatingRecordStore {
    ValidatingRecordStore::with_config(
        libp2p::PeerId::random(),
        ValidationConfig {
            max_record_size,
            ..Default::default()
        },
    )
}

fn gen_keypair_and_record(owner_id: PeerId, domain: &str) -> (MlDsaKeyPair, DarkDomainRecord) {
    let mut rng = rand::thread_rng();
    let signing_keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
    let (kem_public, _kem_secret) = MlKem768::keygen().unwrap();
    let record = DarkDomainRecord::new(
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
    (signing_keypair, record)
}

/// The DHT key a record must live under: the single shared derivation of its domain.
fn record_key(record: &DarkDomainRecord) -> RecordKey {
    RecordKey::new(&DarkResolver::domain_to_dht_key(&record.domain))
}

/// 32-byte domain-key value for tombstone assertions.
fn domain_key_bytes(domain: &str) -> [u8; 32] {
    let key = DarkResolver::domain_to_dht_key(domain);
    let mut out = [0u8; 32];
    out.copy_from_slice(&key);
    out
}

fn dark_value(record: &DarkDomainRecord) -> Vec<u8> {
    let mut v = vec![DARK_DOMAIN_RECORD_PREFIX];
    v.extend_from_slice(&bincode::serialize(record).unwrap());
    v
}

fn index_value(record: &PeerIdIndexRecord) -> Vec<u8> {
    let mut v = vec![PEER_ID_INDEX_RECORD_PREFIX];
    v.extend_from_slice(&bincode::serialize(record).unwrap());
    v
}

fn tombstone_value(record: &DarkDomainRemovalRecord) -> Vec<u8> {
    let mut v = vec![TOMBSTONE_RECORD_PREFIX];
    v.extend_from_slice(&bincode::serialize(record).unwrap());
    v
}

#[test]
fn test_reject_oversize_record() {
    // A valid record over the cap must be rejected with ValueTooLarge
    let mut tiny = make_store(100);
    let (_kp, record) = gen_keypair_and_record(PeerId::random(), "oversize-tiny.dark");
    let k = record_key(&record);
    let err = tiny
        .put(Record::new(k.clone(), dark_value(&record)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::ValueTooLarge));
    assert_eq!(tiny.metrics().errors_by_category().get("too_large"), Some(&1));

    // The same class of record passes with a generous cap
    let mut generous = make_store(100_000);
    let (_kp2, record2) = gen_keypair_and_record(PeerId::random(), "oversize-generous.dark");
    let k2 = record_key(&record2);
    assert!(generous.put(Record::new(k2, dark_value(&record2))).is_ok());
}

#[test]
fn test_reject_unsigned_or_forged_record() {
    let mut store = make_store(10_000);

    // Sanity: a valid signed record is accepted
    let (_kp, record) = gen_keypair_and_record(PeerId::random(), "unsigned-sanity.dark");
    let k = record_key(&record);
    assert!(store.put(Record::new(k.clone(), dark_value(&record))).is_ok());

    // Forged: flip a signature byte
    let (_kp2, mut forged) = gen_keypair_and_record(PeerId::random(), "unsigned-forged.dark");
    forged.signature[0] ^= 0xff;
    let kf = record_key(&forged);
    let err = store
        .put(Record::new(kf.clone(), dark_value(&forged)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));
    assert_eq!(store.metrics().errors_by_category().get("invalid_signature"), Some(&1));
    assert!(store.get(&kf).is_none());

    // Unsigned: empty signature
    let (_kp3, mut unsigned) = gen_keypair_and_record(PeerId::random(), "unsigned-empty.dark");
    unsigned.signature = vec![];
    let ku = record_key(&unsigned);
    let err = store
        .put(Record::new(ku.clone(), dark_value(&unsigned)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));
    assert_eq!(store.metrics().errors_by_category().get("invalid_signature"), Some(&2));
    assert!(store.get(&ku).is_none());
}

#[test]
fn test_reject_expired_record() {
    let mut store = make_store(10_000);
    let (signing_keypair, mut record) = gen_keypair_and_record(PeerId::random(), "expired-test.dark");

    // Force expiry, then re-sign so the signature stays valid
    record.expires_at = 1;
    record.sign(&signing_keypair).unwrap();

    let k = record_key(&record);
    let err = store
        .put(Record::new(k.clone(), dark_value(&record)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));
    assert_eq!(store.metrics().errors_by_category().get("expired"), Some(&1));
    assert!(store.get(&k).is_none());
}

#[test]
fn test_reject_domain_ownership_overwrite() {
    let mut store = make_store(10_000);
    let owner = PeerId::random();

    let (_kp1, record1) = gen_keypair_and_record(owner, "ownership-test.dark");
    let k = record_key(&record1);
    assert!(store.put(Record::new(k.clone(), dark_value(&record1))).is_ok());

    // Overwrite under the same key with a different owner key -> reject
    let (_kp2, record2) = gen_keypair_and_record(owner, "ownership-test.dark");
    let err = store
        .put(Record::new(k.clone(), dark_value(&record2)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));
    assert_eq!(store.metrics().errors_by_category().get("ownership_conflict"), Some(&1));

    // The original record survives the rejected overwrite
    let surviving = store.get(&k).unwrap();
    assert_eq!(surviving.value[1..].to_vec(), bincode::serialize(&record1).unwrap());
}

#[test]
fn test_reject_unauthorized_removal() {
    let mut store = make_store(10_000);
    let owner = PeerId::random();
    let (owner_kp, record) = gen_keypair_and_record(owner, "removal-test.dark");
    let k = record_key(&record);
    let domain_key: [u8; 32] = domain_key_bytes("removal-test.dark");
    assert!(store.put(Record::new(k.clone(), dark_value(&record))).is_ok());

    // A non-owner tombstone must be rejected and must not remove the record
    let mut rng = rand::thread_rng();
    let non_owner_kp = MlDsaKeyPair::generate(&mut rng).unwrap();
    let non_owner_tombstone =
        DarkDomainRemovalRecord::new(domain_key, &non_owner_kp, 1000).unwrap();
    let err = store
        .put(Record::new(k.clone(), tombstone_value(&non_owner_tombstone)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));
    assert_eq!(store.metrics().errors_by_category().get("tombstone_owner_mismatch"), Some(&1));
    assert!(store.get(&k).is_some());

    // An owner-signed tombstone removes the record
    let owner_tombstone =
        DarkDomainRemovalRecord::new(domain_key, &owner_kp, 1001).unwrap();
    assert!(store
        .put(Record::new(k.clone(), tombstone_value(&owner_tombstone)))
        .is_ok());
    assert!(store.get(&k).is_none());
}

#[test]
fn test_reject_second_domain_for_same_peer_id() {
    let mut store = make_store(10_000);
    let owner = PeerId::random();
    let mut rng = rand::thread_rng();
    let signing_keypair = MlDsaKeyPair::generate(&mut rng).unwrap();

    // Index key is derived from the PeerId, so the same peer maps to the same key
    let index_key = RecordKey::new(&DarkResolver::peer_id_to_dht_key(&owner));

    let index1 = PeerIdIndexRecord::new(
        owner,
        "first-domain.dark".to_string(),
        &signing_keypair,
    )
    .unwrap();
    assert!(store
        .put(Record::new(index_key.clone(), index_value(&index1)))
        .is_ok());

    // A different domain for the same PeerId must be rejected
    let index2 = PeerIdIndexRecord::new(
        owner,
        "second-domain.dark".to_string(),
        &signing_keypair,
    )
    .unwrap();
    let err = store
        .put(Record::new(index_key, index_value(&index2)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));
    assert_eq!(store.metrics().errors_by_category().get("peer_id_conflict"), Some(&1));
}

#[test]
fn test_reject_cross_domain_record_planting() {
    // A validly signed record for a.dark planted at the key of b.dark must be
    // rejected: the record's embedded domain derives a different key.
    let mut store = make_store(10_000);
    let owner = PeerId::random();
    let (owner_kp, record) = gen_keypair_and_record(owner, "planted-a.dark");

    let planted_key = RecordKey::new(&DarkResolver::domain_to_dht_key("planted-b.dark"));
    let err = store
        .put(Record::new(planted_key.clone(), dark_value(&record)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));
    assert_eq!(store.metrics().errors_by_category().get("domain_key_mismatch"), Some(&1));
    assert!(store.get(&planted_key).is_none());

    // The stronger attack: relabel the signed record to b.dark WITHOUT
    // re-signing, so the key check would pass. The domain is part of the
    // signed bytes, so the signature no longer verifies and it is rejected.
    let mut relabelled = record.clone();
    relabelled.domain = "planted-b.dark".to_string();
    let err = store
        .put(Record::new(planted_key.clone(), dark_value(&relabelled)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));
    assert!(
        store.get(&planted_key).is_none(),
        "a relabelled record must never be stored"
    );

    // Sanity: the same record under its own key is accepted.
    let a_key = record_key(&record);
    assert!(store.put(Record::new(a_key.clone(), dark_value(&record))).is_ok());

    // P2-9: after an owner-signed tombstone, the removed key stays owned by
    // the tombstone signer until TTL — a third party cannot claim it.
    let tombstone = DarkDomainRemovalRecord::new(
        domain_key_bytes("planted-a.dark"),
        &owner_kp,
        1000,
    )
    .unwrap();
    assert!(store
        .put(Record::new(a_key.clone(), tombstone_value(&tombstone)))
        .is_ok());
    assert!(store.get(&a_key).is_none());

    // Third party: a fresh record for the same domain from a different key is rejected.
    let (_kp2, third) = gen_keypair_and_record(owner, "planted-a.dark");
    let err = store
        .put(Record::new(a_key.clone(), dark_value(&third)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));
    assert_eq!(store.metrics().errors_by_category().get("ownership_conflict"), Some(&1));

    // The owner re-claims the key after removal: the original record was
    // signed by the tombstone signer, so a fresh record from the same key
    // verifies and matches the tombstone owner.
    assert!(store
        .put(Record::new(a_key.clone(), dark_value(&record)))
        .is_ok());
}

#[test]
fn test_unknown_record_types_do_not_exhaust_store() {
    // A flood of unknown-type records must not fill the fixed-capacity store:
    // with the default `reject_unknown_types: true`, every junk record is
    // rejected before storage, so a valid .dark record still stores.
    let mut store = make_store(10_000);
    for i in 0u16..1024 {
        let mut key_bytes = [0u8; 32];
        key_bytes[0..2].copy_from_slice(&i.to_be_bytes());
        // Unknown record type (prefix 0x42) — not a dark-family record.
        let junk = Record::new(RecordKey::new(&key_bytes), vec![0x42, 1, 2, 3]);
        assert!(
            store.put(junk).is_err(),
            "unknown record type must be rejected, not stored"
        );
    }

    // The store must be far from exhausted: a valid .dark record stores fine.
    let owner = PeerId::random();
    let (_kp, record) = gen_keypair_and_record(owner, "flood-guard.dark");
    let k = record_key(&record);
    assert!(
        store.put(Record::new(k.clone(), dark_value(&record))).is_ok(),
        "a valid .dark record must still store after the junk flood"
    );
    assert!(store.get(&k).is_some());
    assert_eq!(
        store.metrics().errors_by_category().get("unsupported_type"),
        Some(&1024)
    );

    // The per-peer limiter throttles the flood: 30 puts/min/peer (the default),
    // then over-budget.
    let mut limiter = qudag_network::rate_limit::PerPeerPutRateLimiter::new(30);
    let flood_peer = libp2p::PeerId::random();
    for _ in 0..30 {
        assert!(limiter.allow(&flood_peer), "peer within budget must be allowed");
    }
    assert!(
        !limiter.allow(&flood_peer),
        "peer over budget must be throttled"
    );
}

// ---------------------------------------------------------------------------
// Stage 1: per-peer inbound put limiter — flood bounded before storage
// ---------------------------------------------------------------------------

fn node_config() -> NetworkConfig {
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

/// A flooding peer cannot block an honest peer's valid record: the per-peer
/// limiter denies the over-budget flood records before storage, while
/// within-budget records and honest peers' records store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_inbound_put_limiter_blocks_storage() {
    // Node A: the observer of the flood (2 puts/min/peer)
    let (mut node_a, handle_a) = P2PNode::new(NetworkConfig {
        max_inbound_puts_per_minute: 2,
        ..node_config()
    })
    .await
    .unwrap();
    node_a.start().await.unwrap();
    let a_run = tokio::spawn(async move {
        let _ = node_a.run().await;
    });

    let a_peer_id = handle_a.local_peer_id().await;
    let a_listeners = wait_for_listeners(&handle_a, Duration::from_secs(10)).await;
    let a_multiaddr = format!("{}/p2p/{}", a_listeners[0], a_peer_id)
        .parse::<libp2p::core::multiaddr::Multiaddr>()
        .unwrap();

    // Flooder B: dials A, puts 4 valid .dark records
    // Single-replica publish path: the default floored-majority quorum needs >=2 reachable peers, so this test deliberately exercises the constrained-peer configuration.
    let (mut node_b, handle_b) = P2PNode::new(NetworkConfig {
        dht_put_quorum: libp2p::kad::Quorum::One,
        ..node_config()
    })
    .await
    .unwrap();
    node_b.start().await.unwrap();
    let b_run = tokio::spawn(async move {
        let _ = node_b.run().await;
    });
    handle_b.dial(a_multiaddr.clone()).await.unwrap();
    assert!(
        wait_for_connection(&handle_b, a_peer_id, Duration::from_secs(10)).await,
        "node B never connected to node A"
    );
    handle_b.add_address(a_peer_id, a_multiaddr.clone()).await.unwrap();

    let owner_flood = PeerId::random();
    let mut flood_keys = Vec::new();
    for i in 1..=4u8 {
        let domain = format!("flood-r{i}.dark");
        let (_kp, record) = gen_keypair_and_record(owner_flood, &domain);
        let key = domain_key_bytes(&domain).to_vec();
        let value = dark_value(&record);
        // FilterBoth: put acks unconditionally, so the await resolves Ok
        handle_b.dht_put(key.clone(), value).await.unwrap();
        flood_keys.push(key);
    }

    // Honest peer C: dials A, puts one valid record
    let (mut node_c, handle_c) = P2PNode::new(node_config()).await.unwrap();
    node_c.start().await.unwrap();
    let c_run = tokio::spawn(async move {
        let _ = node_c.run().await;
    });
    handle_c.dial(a_multiaddr.clone()).await.unwrap();
    assert!(
        wait_for_connection(&handle_c, a_peer_id, Duration::from_secs(10)).await,
        "node C never connected to node A"
    );
    handle_c.add_address(a_peer_id, a_multiaddr.clone()).await.unwrap();

    let (_kp, record5) = gen_keypair_and_record(PeerId::random(), "honest.dark");
    let key5 = domain_key_bytes("honest.dark").to_vec();
    let value5 = dark_value(&record5);
    handle_c.dht_put(key5.clone(), value5).await.unwrap();

    // Abort B and C; wait for A to drop their connections
    b_run.abort();
    c_run.abort();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if handle_a.connected_peers().await.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "node A never lost its connections to B and C"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Fresh observer D: dials A only
    let (mut node_d, handle_d) = P2PNode::new(node_config()).await.unwrap();
    node_d.start().await.unwrap();
    let d_run = tokio::spawn(async move {
        let _ = node_d.run().await;
    });
    handle_d.dial(a_multiaddr.clone()).await.unwrap();
    assert!(
        wait_for_connection(&handle_d, a_peer_id, Duration::from_secs(10)).await,
        "node D never connected to node A"
    );
    handle_d.add_address(a_peer_id, a_multiaddr.clone()).await.unwrap();

    // Honest record (R5): stored — the flood didn't block it
    let r5 = tokio::time::timeout(
        Duration::from_secs(10),
        handle_d.dht_get(key5.clone()),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(r5.is_some(), "honest record R5 must be stored on A");

    // Flood record R1 (within budget): stored
    let r1 = tokio::time::timeout(
        Duration::from_secs(10),
        handle_d.dht_get(flood_keys[0].clone()),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(r1.is_some(), "within-budget flood record R1 must be stored on A");

    // Flood record R3 (over budget): NOT stored — limiter denied before storage
    let r3 = tokio::time::timeout(
        Duration::from_secs(10),
        handle_d.dht_get(flood_keys[2].clone()),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(r3.is_none(), "over-budget flood record R3 must NOT be stored on A");

    // Budget arithmetic: with `max_inbound_puts_per_minute: 2`, B's four
    // in-order puts see R1+R2 consume the two tokens and R3+R4 denied, so
    // this test passes for a budget of 1 or 2 and fails at >= 3, where R3
    // would be stored.
    //
    // Mutation check for the next reviewer: deleting the limiter check in
    // the `PutRecord` arm (p2p.rs) must make this test fail (R3 stored);
    // and the `inbound_put_denials() >= 2` assertion below is what stops
    // the test passing vacuously if B's puts never arrive at A.
    let denials = handle_a.inbound_put_denials().await;
    assert!(
        denials >= 2,
        "limiter must have denied at least 2 of B's 4 puts (got {denials})"
    );

    a_run.abort();
    d_run.abort();
}

#[test]
fn test_reject_malformed_or_overcap_provider_records() {
    let mut store = make_store(10_000);
    let key = RecordKey::new(&[7u8; 32]);
    let valid_addr: Multiaddr = "/ip4/127.0.0.1/tcp/9000".parse().unwrap();

    let mut record = ProviderRecord {
        key: key.clone(),
        provider: libp2p::PeerId::random(),
        expires: None,
        addresses: vec![valid_addr.clone()],
    };

    // Valid record: stored and retrievable
    store.add_provider(record.clone()).unwrap();
    assert_eq!(store.providers(&key).len(), 1);

    // Plausible LISTEN addresses from other libp2p implementations: accepted
    let key2 = RecordKey::new(&[8u8; 32]);
    let peer = libp2p::PeerId::random();
    for addr in [
        format!("/ip4/127.0.0.1/tcp/9000/p2p/{peer}").parse::<Multiaddr>().unwrap(),
        "/ip4/127.0.0.1/udp/9000/quic-v1".parse().unwrap(),
        "/dns4/example.com/tcp/9000".parse().unwrap(),
    ] {
        store
            .add_provider(ProviderRecord {
                key: key2.clone(),
                provider: libp2p::PeerId::random(),
                expires: None,
                addresses: vec![addr],
            })
            .unwrap();
    }
    assert_eq!(store.providers(&key2).len(), 3);

    // 33-byte key: rejected
    record.key = RecordKey::new(&[7u8; 33]);
    assert!(store.add_provider(record.clone()).is_err());

    // Unspecified IP: rejected
    record.key = key.clone();
    record.addresses = vec!["/ip4/0.0.0.0/tcp/9000".parse().unwrap()];
    assert!(store.add_provider(record.clone()).is_err());

    // Port 0: rejected
    record.addresses = vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()];
    assert!(store.add_provider(record.clone()).is_err());

    // Empty addresses: rejected
    record.addresses = vec![];
    assert!(store.add_provider(record.clone()).is_err());

    // 8 distinct providers fit; a 9th distinct one is rejected
    record.addresses = vec![valid_addr.clone()];
    for _ in 0..7 {
        record.provider = libp2p::PeerId::random();
        store.add_provider(record.clone()).unwrap();
    }
    assert_eq!(store.providers(&key).len(), 8);
    record.provider = libp2p::PeerId::random();
    assert!(store.add_provider(record.clone()).is_err());

    // Re-announce of an existing provider on a full key: accepted
    record.provider = store.providers(&key)[0].provider;
    store.add_provider(record).unwrap();
    assert_eq!(store.providers(&key).len(), 8);
}
