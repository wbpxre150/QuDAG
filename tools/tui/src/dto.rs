//! Hand-mirrored serde DTOs for the node's messenger JSON-RPC methods.
//!
//! Field names and shapes mirror the server-side structs exactly — verified
//! against `core/messenger/src/rpc.rs`, `core/messenger/src/contacts.rs`,
//! and `core/messenger/src/state.rs` (contract table: explorer-1 §2 of the
//! plan's evidence reports). Keep them in sync if the server DTOs change.
//!
//! GOTCHA: [`Contact::public_signing_key`] / [`Contact::public_kem_key`]
//! arrive as JSON arrays of 1952 / 1184 numbers. NEVER render them; show
//! [`key_fingerprint`] instead (the same derivation the server applies in
//! `core/messenger/src/rpc.rs::key_fingerprint`).

use serde::{Deserialize, Serialize};

/// `messenger_identity` result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityInfo {
    /// Dark address, e.g. `"alice.dark"`.
    pub dark_address: String,
    /// Base58 libp2p PeerId of the identity's app.
    pub app_peer_id: String,
    /// Hex fingerprint of the ML-DSA signing key (first 16 key bytes).
    pub signing_key_fingerprint: String,
    /// Length of the ML-KEM public key in bytes (1184).
    pub kem_key_length: usize,
    /// `"client"` or `"relay"`.
    pub node_role: String,
}

/// `messenger_status` result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessengerStatus {
    /// The identity, when one exists (cold start: `None`/absent).
    pub identity: Option<IdentityInfo>,
    /// Base58 PeerIds of currently connected peers.
    pub connected_peers: Vec<String>,
    /// Number of live onion circuits.
    pub circuit_count: u64,
    /// Incoming messages dropped by the onion path.
    pub dropped_incoming: u64,
    /// `"client"` or `"relay"`.
    pub node_role: String,
}

/// `messenger_send` result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendResult {
    /// The sent message's id.
    pub message_id: String,
    /// The circuit's hop PeerIds (base58), intermediate to exit.
    pub circuit_hops: Vec<String>,
}

/// One inbox entry (`messenger_inbox`, oldest first).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxEntry {
    /// Message id.
    pub id: String,
    /// Sender dark address.
    pub from_address: String,
    /// Recipient dark address.
    pub to_address: String,
    /// Received at, epoch seconds.
    pub timestamp: i64,
    /// Whether the message has been read.
    pub read: bool,
    /// Read at, epoch seconds (when read).
    pub read_at: Option<i64>,
}

/// `messenger_read` result (index is 1-based).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadResult {
    /// Message id.
    pub id: String,
    /// Sender dark address.
    pub from_address: String,
    /// Received at, epoch seconds.
    pub timestamp: i64,
    /// Decrypted message body.
    pub plaintext: String,
}

/// A contact (`messenger_contacts_list` / `messenger_contacts_add`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    /// Dark address (e.g. `"alice.dark"`).
    pub dark_address: String,
    /// Display name.
    pub display_name: String,
    /// Base58 libp2p PeerId of the contact's node.
    pub peer_id: String,
    /// ML-DSA public key bytes (1952) — never render; fingerprint instead.
    pub public_signing_key: Vec<u8>,
    /// ML-KEM public key bytes (1184) — never render; fingerprint instead.
    pub public_kem_key: Vec<u8>,
    /// Advertised multiaddr strings (server-side `#[serde(default)]`).
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Reputation score (0.0 - 1.0).
    pub reputation: f64,
    pub first_contact: i64,
    /// Last time the contact was seen, epoch seconds.
    pub last_seen: Option<i64>,
}

/// `messenger_dht_metrics` result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhtMetrics {
    /// Number of dark domains registered by this node.
    pub domains_registered: u64,
    /// Domain of the last resolve attempt.
    pub last_resolve_domain: Option<String>,
    /// Whether the last resolve succeeded.
    pub last_resolve_found: Option<bool>,
    /// DHT quorum size (hardcoded 2 server-side).
    pub quorum: u32,
}

/// One `{ip, port}` entry of [`DarkStatus::addresses`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkAddress {
    /// IP as a JSON string (the server serializes `IpAddr` that way).
    pub ip: String,
    /// Port.
    pub port: u16,
}

/// `messenger_dark_status` / `messenger_dark_register` result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DarkStatus {
    /// The registered dark domain.
    pub domain: String,
    /// Whether the domain is registered.
    pub registered: bool,
    /// Registration expiry, epoch seconds.
    pub expires_at: Option<u64>,
    /// Advertised addresses.
    pub addresses: Vec<NetworkAddress>,
    /// Whether this call found an existing registration (server-side
    /// `#[serde(default)]`).
    #[serde(default)]
    pub already: bool,
}

/// `messenger_dark_check` result. A missing domain is `found: false` with
/// `error: null` — a normal state, not an RPC error.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DarkCheckResult {
    /// The checked domain.
    pub domain: String,
    /// Whether the domain resolved to a signature-verified record.
    pub found: bool,
    /// The owner's base58 app peer id (when found).
    pub peer_id: Option<String>,
    /// Hex fingerprint of the owner's signing key (when found).
    pub signing_key_fingerprint: Option<String>,
    /// Length of the owner's ML-KEM public key (when found).
    pub kem_key_length: Option<usize>,
    /// Record expiry, epoch seconds (when found).
    pub expires_at: Option<u64>,
}

/// Params for `messenger_identity`: `{"name": <string|null>}`.
pub fn identity_params(name: Option<&str>) -> serde_json::Value {
    serde_json::json!({ "name": name })
}

/// Params for `messenger_send`: `{"address": <str>, "text": <str>}`.
pub fn send_params(address: &str, text: &str) -> serde_json::Value {
    serde_json::json!({ "address": address, "text": text })
}

/// Params for `messenger_read`: `{"index": <u64>}` — **1-based**.
pub fn read_params(index: u64) -> serde_json::Value {
    serde_json::json!({ "index": index })
}

/// Params for `messenger_contacts_add`: `{"address": <str>,
/// "display_name"?: <str>}` (the optional key is omitted when `None`).
pub fn contacts_add_params(address: &str, display_name: Option<&str>) -> serde_json::Value {
    match display_name {
        Some(name) => serde_json::json!({ "address": address, "display_name": name }),
        None => serde_json::json!({ "address": address }),
    }
}

/// Params for `messenger_contacts_remove`: `{"address": <str>}`.
pub fn contacts_remove_params(address: &str) -> serde_json::Value {
    serde_json::json!({ "address": address })
}

/// Params for `messenger_dark_check`: `{"domain": <str>}`.
pub fn dark_check_params(domain: &str) -> serde_json::Value {
    serde_json::json!({ "domain": domain })
}

/// Hex fingerprint of the first 16 bytes of a public key — an exact mirror
/// of the server's `key_fingerprint` (`core/messenger/src/rpc.rs`).
pub fn key_fingerprint(public_signing_key: &[u8]) -> String {
    let bytes = &public_signing_key[..public_signing_key.len().min(16)];
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_builders_have_exact_params() {
        assert_eq!(
            identity_params(None),
            serde_json::json!({ "name": null })
        );
        assert_eq!(
            identity_params(Some("alice")),
            serde_json::json!({ "name": "alice" })
        );
        assert_eq!(
            send_params("bob.dark", "hi"),
            serde_json::json!({ "address": "bob.dark", "text": "hi" })
        );
        assert_eq!(read_params(1), serde_json::json!({ "index": 1 }));
        assert_eq!(
            contacts_add_params("bob.dark", None),
            serde_json::json!({ "address": "bob.dark" })
        );
        assert_eq!(
            contacts_add_params("bob.dark", Some("bob")),
            serde_json::json!({ "address": "bob.dark", "display_name": "bob" })
        );
        assert_eq!(
            dark_check_params("alice.dark"),
            serde_json::json!({ "domain": "alice.dark" })
        );
    }

    #[test]
    fn key_fingerprint_matches_server_derivation() {
        // Mirrors core/messenger/src/rpc.rs::key_fingerprint: hex of the
        // first 16 bytes only.
        let key: Vec<u8> = (0..32u8).collect();
        assert_eq!(key_fingerprint(&key), "000102030405060708090a0b0c0d0e0f");
        // Shorter keys use every byte they have.
        assert_eq!(key_fingerprint(&[0xab, 0xcd]), "abcd");
    }

    #[test]
    fn dtos_roundtrip_the_live_wire_shapes() {
        // Exact JSON observed live (rust-triage §5) must deserialize.
        let identity: IdentityInfo = serde_json::from_str(
            r#"{"app_peer_id":"12D3KooW","dark_address":"triage.dark","kem_key_length":1184,"node_role":"client","signing_key_fingerprint":"396fa40f3546b4c1b717ebf65c7ba6f1"}"#,
        )
        .expect("live identity shape");
        assert_eq!(identity.dark_address, "triage.dark");

        let status: MessengerStatus = serde_json::from_str(
            r#"{"circuit_count":0,"connected_peers":["12D3KooW"],"dropped_incoming":0,"identity":null,"node_role":"client"}"#,
        )
        .expect("live status shape");
        assert!(status.identity.is_none());

        let dark: DarkStatus = serde_json::from_str(
            r#"{"addresses":[{"ip":"127.0.0.1","port":18110}],"already":false,"domain":"triage.dark","expires_at":1797234506,"registered":true}"#,
        )
        .expect("live dark status shape");
        assert!(dark.registered);
        assert_eq!(dark.addresses[0].port, 18110);
    }
}