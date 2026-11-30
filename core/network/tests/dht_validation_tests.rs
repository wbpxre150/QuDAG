//! Store-level validation tests for the `ValidatingRecordStore`.
//!
//! Each test exercises the store directly (insert a record, then assert the
//! rejection or retention of the record).

use qudag_crypto::ml_dsa::MlDsaKeyPair;
use qudag_crypto::ml_kem::MlKem768;
use qudag_network::dark_resolver::{
    DarkDomainRecord, DarkDomainRemovalRecord, DarkResolver, PeerIdIndexRecord,
};
use qudag_network::dht_validation::{
    DARK_DOMAIN_RECORD_PREFIX, PEER_ID_INDEX_RECORD_PREFIX, TOMBSTONE_RECORD_PREFIX,
    ValidatingRecordStore, ValidationConfig,
};
use qudag_network::types::{NetworkAddress, PeerId};
use libp2p::kad::{Record, RecordKey};
use libp2p::kad::store::RecordStore;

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
