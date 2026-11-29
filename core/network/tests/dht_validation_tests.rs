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

fn key(seed: u8) -> RecordKey {
    RecordKey::new(&[seed; 32])
}

fn gen_keypair_and_record(owner_id: PeerId) -> (MlDsaKeyPair, DarkDomainRecord) {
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
    )
    .unwrap();
    (signing_keypair, record)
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
    let (_kp, record) = gen_keypair_and_record(PeerId::random());
    let err = tiny
        .put(Record::new(key(0x10), dark_value(&record)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::ValueTooLarge));

    // The same class of record passes with a generous cap
    let mut generous = make_store(100_000);
    let (_kp2, record2) = gen_keypair_and_record(PeerId::random());
    assert!(generous.put(Record::new(key(0x11), dark_value(&record2))).is_ok());
}

#[test]
fn test_reject_unsigned_or_forged_record() {
    let mut store = make_store(10_000);

    // Sanity: a valid signed record is accepted
    let (_kp, record) = gen_keypair_and_record(PeerId::random());
    assert!(store.put(Record::new(key(0x20), dark_value(&record))).is_ok());

    // Forged: flip a signature byte
    let (_kp2, mut forged) = gen_keypair_and_record(PeerId::random());
    forged.signature[0] ^= 0xff;
    let err = store
        .put(Record::new(key(0x21), dark_value(&forged)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));
    assert!(store.get(&key(0x21)).is_none());

    // Unsigned: empty signature
    let (_kp3, mut unsigned) = gen_keypair_and_record(PeerId::random());
    unsigned.signature = vec![];
    let err = store
        .put(Record::new(key(0x22), dark_value(&unsigned)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));
    assert!(store.get(&key(0x22)).is_none());
}

#[test]
fn test_reject_expired_record() {
    let mut store = make_store(10_000);
    let (signing_keypair, mut record) = gen_keypair_and_record(PeerId::random());

    // Force expiry, then re-sign so the signature stays valid
    record.expires_at = 1;
    record.sign(&signing_keypair).unwrap();

    let err = store
        .put(Record::new(key(0x30), dark_value(&record)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));
    assert!(store.get(&key(0x30)).is_none());
}

#[test]
fn test_reject_domain_ownership_overwrite() {
    let mut store = make_store(10_000);
    let owner = PeerId::random();

    let (_kp1, record1) = gen_keypair_and_record(owner);
    assert!(store.put(Record::new(key(0x40), dark_value(&record1))).is_ok());

    // Overwrite under the same key with a different owner key -> reject
    let (_kp2, record2) = gen_keypair_and_record(owner);
    let err = store
        .put(Record::new(key(0x40), dark_value(&record2)))
        .unwrap_err();
    assert!(matches!(err, libp2p::kad::store::Error::MaxRecords));

    // The original record survives the rejected overwrite
    let surviving = store.get(&key(0x40)).unwrap();
    assert_eq!(surviving.value[1..].to_vec(), bincode::serialize(&record1).unwrap());
}

#[test]
fn test_reject_unauthorized_removal() {
    let mut store = make_store(10_000);
    let k = key(0x50);
    let domain_key: [u8; 32] = [0x50; 32];

    let owner = PeerId::random();
    let (owner_kp, record) = gen_keypair_and_record(owner);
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
}
