//! RPC-facing trait and DTOs for the node-side messenger service.
//!
//! [`MessengerRpc`] is the seam the node's JSON-RPC server uses to reach
//! [`crate::state::MessengerState`]; all response DTOs are plain serde types
//! so the server can serialize them without knowing about the stores.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::contacts::Contact;
use crate::state::DarkStatus;
use crate::MessengerError;

/// Errors surfaced by the messenger RPC surface.
#[derive(Debug, Error)]
pub enum MessengerRpcError {
    /// A domain-level messenger error (identity, crypto, stores, DHT).
    #[error("{0}")]
    Domain(#[from] MessengerError),

    /// A P2P transport error (circuit build, payload send, directory).
    #[error("p2p error: {0}")]
    P2P(String),

    /// Any other failure (peer id parsing, encoding).
    #[error("{0}")]
    Other(String),
}

/// Identity info returned by `messenger_identity`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityInfo {
    /// The identity's dark address (e.g. "alice.dark").
    pub dark_address: String,
    /// Base58 libp2p PeerId of the node's persistent swarm identity.
    pub app_peer_id: String,
    /// Hex fingerprint of the ML-DSA signing public key (first 16 bytes).
    pub signing_key_fingerprint: String,
    /// Length of the ML-KEM public key in bytes (1184 for ML-KEM-768).
    pub kem_key_length: usize,
    /// Node role label ("client" or "relay").
    pub node_role: String,
}

impl IdentityInfo {
    /// Build from a loaded identity store.
    pub fn from_store(identity: &crate::identity::IdentityStore) -> Self {
        let node_role = identity
            .app_peer_id()
            .parse::<libp2p::PeerId>()
            .map(|peer_id| {
                if qudag_network::is_relay_peerid(&peer_id) {
                    "relay"
                } else {
                    "client"
                }
            })
            .unwrap_or("client")
            .to_string();
        Self {
            dark_address: identity.dark_address().to_string(),
            app_peer_id: identity.app_peer_id().to_string(),
            signing_key_fingerprint: key_fingerprint(&identity.identity().signing_public_key),
            kem_key_length: identity.identity().kem_public_key.len(),
            node_role,
        }
    }
}

/// Node + messenger status returned by `messenger_status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessengerStatus {
    /// The node's identity, if one has been created.
    pub identity: Option<IdentityInfo>,
    /// Connected peers (base58 PeerIds).
    pub connected_peers: Vec<String>,
    /// Onion circuits built by this node's messenger.
    pub circuit_count: u64,
    /// Inbound onion messages dropped because the delivery queue was full.
    pub dropped_incoming: u64,
    /// Node role label ("client" or "relay").
    pub node_role: String,
}

/// Result of `messenger_send`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendResult {
    /// The sent message's id.
    pub message_id: String,
    /// The circuit's hop PeerIds (base58), intermediate to exit.
    pub circuit_hops: Vec<String>,
}

/// One inbox entry (content stays encrypted at rest; no plaintext here).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxEntry {
    /// The message id.
    pub id: String,
    /// Sender's dark address.
    pub from_address: String,
    /// Recipient's dark address.
    pub to_address: String,
    /// Message timestamp, epoch seconds.
    pub timestamp: i64,
    /// Whether the message has been read.
    pub read: bool,
    /// When the message was read, epoch seconds.
    pub read_at: Option<i64>,
}

/// Result of `messenger_read` (decrypted plaintext).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadResult {
    /// The message id.
    pub id: String,
    /// Sender's dark address.
    pub from_address: String,
    /// Message timestamp, epoch seconds.
    pub timestamp: i64,
    /// The decrypted plaintext.
    pub plaintext: String,
}

/// DHT metrics tracked by the messenger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhtMetrics {
    /// Dark domains this node has registered.
    pub domains_registered: u64,
    /// Domain of the last `resolve` call, if any.
    pub last_resolve_domain: Option<String>,
    /// Whether the last `resolve` found a signature-verified record.
    pub last_resolve_found: Option<bool>,
    /// The publish quorum for dark records.
    pub quorum: u32,
}

/// Result of `messenger_dark_check`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DarkCheckResult {
    /// The checked domain.
    pub domain: String,
    /// Whether the domain resolved to a signature-verified record.
    pub found: bool,
    /// The owner's base58 app peer id (when found).
    pub peer_id: Option<String>,
    /// Hex fingerprint of the owner's ML-DSA signing key (when found).
    pub signing_key_fingerprint: Option<String>,
    /// Length of the owner's ML-KEM public key in bytes (when found).
    pub kem_key_length: Option<usize>,
    /// Record expiration, epoch seconds (when found).
    pub expires_at: Option<u64>,
}

/// Hex-encode the first 16 bytes of a public key as its fingerprint.
pub fn key_fingerprint(key: &[u8]) -> String {
    let bytes = &key[..key.len().min(16)];
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The node-side messenger service, reached over JSON-RPC.
#[async_trait::async_trait]
pub trait MessengerRpc: Send + Sync {
    /// Identity info; creates and persists the identity when `name` is
    /// provided and none exists yet (clear error when neither exists).
    async fn identity_info(
        &self,
        name: Option<String>,
    ) -> Result<IdentityInfo, MessengerRpcError>;

    /// Node + messenger status.
    async fn status(&self) -> Result<MessengerStatus, MessengerRpcError>;

    /// Send an end-to-end encrypted message to a dark address.
    async fn send_message(
        &self,
        address: &str,
        text: &str,
    ) -> Result<SendResult, MessengerRpcError>;

    /// List inbox entries, oldest first.
    async fn inbox(&self) -> Result<Vec<InboxEntry>, MessengerRpcError>;

    /// Read and decrypt the 1-based inbox entry; marks it read.
    async fn read_message(&self, index: usize) -> Result<ReadResult, MessengerRpcError>;

    /// Add a contact by resolving its dark address (signature verified).
    async fn contacts_add(
        &self,
        address: &str,
        display_name: Option<String>,
    ) -> Result<Contact, MessengerRpcError>;

    /// Remove a contact by dark address.
    async fn contacts_remove(&self, address: &str) -> Result<(), MessengerRpcError>;

    /// List all contacts.
    async fn contacts_list(&self) -> Result<Vec<Contact>, MessengerRpcError>;

    /// DHT metrics tracked by the messenger.
    async fn dht_metrics(&self) -> DhtMetrics;

    /// Register the node's identity under its dark address.
    async fn dark_register(&self) -> Result<DarkStatus, MessengerRpcError>;

    /// Revoke the node's dark registration.
    async fn dark_revoke(&self) -> Result<(), MessengerRpcError>;

    /// Check whether a dark domain resolves to a verified record.
    async fn dark_check(&self, domain: &str) -> Result<DarkCheckResult, MessengerRpcError>;

    /// The node's own dark registration status.
    async fn dark_status(&self) -> Result<DarkStatus, MessengerRpcError>;
}
