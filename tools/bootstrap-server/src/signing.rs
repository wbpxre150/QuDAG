//! ML-DSA signing of bootstrap responses.
//!
//! The canonical fields of a bootstrap response are serialized with bincode,
//! hashed with BLAKE3, and signed with the server's ML-DSA keypair. Clients
//! reconstruct the same message from the JSON response and verify it against
//! their pinned ML-DSA public keys. The exact byte layout and field order are
//! part of the wire contract — do not change them without bumping
//! `/qudag/bootstrap/2` (or otherwise flagging the breaking change).

use serde::{Deserialize, Serialize};

use qudag_crypto::ml_dsa::{MlDsaKeyPair, MlDsaPublicKey};

/// Canonical response fields covered by the signature.
///
/// The field order is significant: bincode serializes structs in declaration
/// order, so this is also the wire signable layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalBootstrapFields {
    pub bootstrap_peers: Vec<String>,
    pub server_multiaddrs: Vec<String>,
    pub peer_count_available: usize,
    pub server_peer_id: String,
    pub timestamp: u64,
    pub ttl_seconds: u64,
    pub bootstrap_mode: bool,
}

/// The 32-byte BLAKE3 message that is actually signed.
pub fn signing_message(fields: &CanonicalBootstrapFields) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let bytes = bincode::serialize(fields)?;
    Ok(blake3::hash(&bytes).as_bytes().to_vec())
}

/// Sign the canonical fields with the server's ML-DSA keypair.
pub fn sign_canonical_fields(
    keypair: &MlDsaKeyPair,
    fields: &CanonicalBootstrapFields,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let mut rng = rand::thread_rng();
    let message = signing_message(fields)?;
    Ok(keypair.sign(&message, &mut rng)?)
}

/// Verify a canonical-fields signature against a pinned ML-DSA public key.
pub fn verify_canonical_fields(
    public_key: &[u8],
    fields: &CanonicalBootstrapFields,
    signature: &[u8],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let message = signing_message(fields)?;
    let key = MlDsaPublicKey::from_bytes(public_key)?;
    Ok(key.verify(&message, signature)?)
}
