//! Automated receive-path proof (Stage 7, P2-14): an outbound `Message`
//! built by a sender's inbox core flows through `handle_incoming` into a
//! receiver's inbox, `read 1` returns the plaintext and marks it read, and
//! the negatives (tampered signature, wrong recipient, replayed id,
//! oversized payload) are each rejected by a distinct check.
//!
//! Both states are built without a live network via the `Inbox` seam:
//! `Inbox::new` carries no P2P handle and no DHT resolver, so sender
//! verification goes through the stored contacts (the DHT fallback for
//! unknown senders is never exercised here).

use std::sync::Arc;

use qudag_messenger::contacts::{Contact, ContactStore};
use qudag_messenger::crypto::MessengerCrypto;
use qudag_messenger::identity::IdentityStore;
use qudag_messenger::message::MessageStore;
use qudag_messenger::state::Inbox;
use qudag_messenger::MessengerError;
use qudag_network::onion::cells::MAX_MESSAGE_SIZE;

fn test_peer_id() -> String {
    let kp = libp2p::identity::Keypair::generate_ed25519();
    libp2p::PeerId::from(kp.public()).to_base58()
}

/// Build a network-free inbox core with a fresh identity in `dir`.
async fn make_inbox(dir: &std::path::Path, name: &str) -> (Inbox, Arc<IdentityStore>) {
    let identity = Arc::new(
        IdentityStore::load_or_create(dir, name, &test_peer_id()).expect("identity"),
    );
    let contacts = Arc::new(ContactStore::new(dir).await.expect("contacts"));
    let messages = Arc::new(MessageStore::new(dir).await.expect("messages"));
    let inbox = Inbox::new(Some(Arc::clone(&identity)), contacts, messages);
    (inbox, identity)
}

/// Store `other` as a contact (keys from the other identity).
async fn add_contact(store: &ContactStore, other: &IdentityStore) {
    store
        .add(Contact::new(
            other.dark_address().to_string(),
            other.dark_address().to_string(),
            test_peer_id(),
            other.identity().signing_public_key.clone(),
            other.identity().kem_public_key.clone(),
            vec![],
        ))
        .await
        .expect("add contact");
}

/// Shared setup: two temp-dir identities with each other as a contact.
///
/// The tempdirs are returned so the caller keeps them alive (the stores
/// persist into them on every mutation).
async fn two_nodes() -> (
    Inbox,
    Arc<IdentityStore>,
    Inbox,
    Arc<IdentityStore>,
    tempfile::TempDir,
    tempfile::TempDir,
) {
    let alice_dir = tempfile::tempdir().expect("alice dir");
    let bob_dir = tempfile::tempdir().expect("bob dir");
    let (alice, alice_id) = make_inbox(alice_dir.path(), "alice").await;
    let (bob, bob_id) = make_inbox(bob_dir.path(), "bob").await;

    // Alice needs bob's KEM key to encrypt; bob needs alice's signing key
    // to verify (contact branch, no DHT fallback).
    add_contact(alice.contacts(), &bob_id).await;
    add_contact(bob.contacts(), &alice_id).await;

    (alice, alice_id, bob, bob_id, alice_dir, bob_dir)
}

#[tokio::test]
async fn delivery_roundtrip_inbox_and_read() {
    let (alice, _alice_id, bob, _bob_id, _alice_dir, _bob_dir) = two_nodes().await;

    let message = alice
        .build_outbound_message("bob.dark", "hello from alice")
        .await
        .expect("build outbound");
    let payload = bincode::serialize(&message).expect("serialize");

    let id = bob
        .handle_incoming(libp2p::PeerId::random(), &payload)
        .await
        .expect("handle incoming");
    assert_eq!(id, message.id);

    // Inbox lists the message, unread.
    let inbox = bob.messages().list_inbox().await;
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].from_address, "alice.dark");
    assert_eq!(inbox[0].to_address, "bob.dark");
    assert!(!inbox[0].read);

    // `read 1` returns the plaintext and marks it read.
    let read = bob.read_message(1).await.expect("read 1");
    assert_eq!(read.plaintext, "hello from alice");
    assert_eq!(read.from_address, "alice.dark");
    let stored = bob.messages().get_inbox(1).await.expect("get 1");
    assert!(stored.read);
    assert!(stored.read_at.is_some());
}

#[tokio::test]
async fn tampered_signature_rejected() {
    let (alice, _alice_id, bob, _bob_id, _alice_dir, _bob_dir) = two_nodes().await;

    let mut message = alice
        .build_outbound_message("bob.dark", "hello")
        .await
        .expect("build outbound");
    // Corrupt the ML-DSA signature: the tuple itself is intact, so this
    // must fail signature verification (not deserialization or dedupe).
    *message.signature.last_mut().expect("signature byte") ^= 0x01;
    let payload = bincode::serialize(&message).expect("serialize");

    let err = bob
        .handle_incoming(libp2p::PeerId::random(), &payload)
        .await
        .expect_err("tampered signature must be rejected");
    assert!(
        err.to_string().contains("signature verification failed"),
        "unexpected error: {err}"
    );
    assert!(bob.messages().list_inbox().await.is_empty());
}

#[tokio::test]
async fn wrong_recipient_rejected() {
    let (alice, alice_id, bob, _bob_id, _alice_dir, _bob_dir) = two_nodes().await;

    // A validly signed message addressed to a third party: the signature
    // covers the (changed) tuple, so this must fail the recipient check,
    // not signature verification.
    let mut message = alice
        .build_outbound_message("bob.dark", "hello")
        .await
        .expect("build outbound");
    message.to_address = "carol.dark".to_string();
    message.signature =
        MessengerCrypto::sign(alice_id.signing_keypair(), &message.signing_input())
            .expect("re-sign");
    let payload = bincode::serialize(&message).expect("serialize");

    let err = bob
        .handle_incoming(libp2p::PeerId::random(), &payload)
        .await
        .expect_err("wrong recipient must be rejected");
    assert!(
        err.to_string().contains("not addressed to"),
        "unexpected error: {err}"
    );
    assert!(bob.messages().list_inbox().await.is_empty());
}

#[tokio::test]
async fn replayed_duplicate_id_rejected() {
    let (alice, _alice_id, bob, _bob_id, _alice_dir, _bob_dir) = two_nodes().await;

    let message = alice
        .build_outbound_message("bob.dark", "hello")
        .await
        .expect("build outbound");
    let payload = bincode::serialize(&message).expect("serialize");

    bob.handle_incoming(libp2p::PeerId::random(), &payload)
        .await
        .expect("first delivery");
    // The identical serialized bytes again: signature and recipient are
    // fine, so this must fail the inbox id-dedupe.
    let err = bob
        .handle_incoming(libp2p::PeerId::random(), &payload)
        .await
        .expect_err("replayed id must be rejected");
    assert!(
        matches!(err, MessengerError::DuplicateMessage(_)),
        "unexpected error: {err}"
    );
    assert_eq!(bob.messages().list_inbox().await.len(), 1);
}

#[tokio::test]
async fn oversized_payload_rejected() {
    let (_alice, _alice_id, bob, _bob_id, _alice_dir, _bob_dir) = two_nodes().await;

    // Larger than MAX_MESSAGE_SIZE: rejected before any deserialization.
    let payload = vec![0u8; MAX_MESSAGE_SIZE + 1];
    let err = bob
        .handle_incoming(libp2p::PeerId::random(), &payload)
        .await
        .expect_err("oversized payload must be rejected");
    assert!(
        matches!(err, MessengerError::PayloadTooLarge { .. }),
        "unexpected error: {err}"
    );
    assert!(bob.messages().list_inbox().await.is_empty());
}
