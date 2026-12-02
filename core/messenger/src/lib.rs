//! QuDAG messenger core: quantum-resistant identity, envelope crypto, and
//! JSON-persisted message/contacts stores.
//!
//! This crate is the storage and crypto foundation for the `qudag messenger`
//! surface; later layers add RPC orchestration on top.
//!
//! # Modules
//!
//! - [`identity`] — node identity (ML-DSA signing + ML-KEM keys, dark
//!   address), persisted atomically as `<data_dir>/messenger/identity.json`
//!   (mode 0600).
//! - [`crypto`] — ML-KEM-768 + ChaCha20-Poly1305 envelope encryption and
//!   ML-DSA-65 signing/verification.
//! - [`message`] — inbox/outbox stores persisted as pretty JSON.
//! - [`contacts`] — contacts store persisted as pretty JSON.

mod fsutil;

pub mod contacts;
pub mod crypto;
pub mod identity;
pub mod message;
pub mod rpc;
pub mod state;

use std::time::{SystemTime, UNIX_EPOCH};

use qudag_network::dark_resolver::DarkResolverError;
use thiserror::Error;

pub use contacts::{Contact, ContactStore};
pub use crypto::{EncryptedEnvelope, MessengerCrypto};
pub use identity::{IdentityStore, NodeIdentity, MESSENGER_DIR};
pub use message::{Message, MessageStore};
pub use state::{DarkStatus, Inbox, MessengerState, ResolvedRecord};

/// Errors that can occur in the messenger.
#[derive(Debug, Error)]
pub enum MessengerError {
    /// I/O failure (read, write, directory creation).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization/deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// bincode serialization/deserialization failure.
    #[error("bincode error: {0}")]
    Bincode(#[from] bincode::Error),

    /// Cryptographic operation failure (key generation, KEM, AEAD, ML-DSA).
    #[error("crypto error: {0}")]
    Crypto(String),

    /// The requested identity name does not match the stored identity.
    #[error("identity mismatch at {path}: stored {stored}, requested {requested}")]
    IdentityMismatch { path: String, stored: String, requested: String },

    /// No message at the requested (1-based) index.
    #[error("message not found at index {0}")]
    MessageNotFound(usize),

    /// No contact with the given dark address.
    #[error("contact not found: {0}")]
    ContactNotFound(String),

    /// A contact with the given dark address already exists.
    #[error("contact already exists: {0}")]
    ContactExists(String),

    /// A message with the same id is already in the inbox (replayed cell).
    #[error("duplicate message id in inbox: {0}")]
    DuplicateMessage(String),

    /// An inbound payload exceeds the onion `MAX_MESSAGE_SIZE` limit.
    #[error("payload too large: {size} bytes (limit {limit})")]
    PayloadTooLarge { size: usize, limit: usize },

    /// No messenger identity exists yet (create one with a name first).
    #[error("no messenger identity: create one with `qudag messenger identity --name <name>`")]
    NoIdentity,

    /// The domain is already registered under a different identity key. The
    /// record is cryptographically owned by that key (the DHT record
    /// validator rejects different-key rebinding on every replica), so the
    /// node cannot rebind it.
    #[error("domain {domain} is registered under a different identity key; choose another name or wait for the record TTL to expire")]
    DomainKeyMismatch { domain: String },

    /// Dark domain resolver failure (registration, lookup, revocation).
    #[error("dark domain error: {0}")]
    Dark(DarkResolverError),
}

/// Convenience result type for messenger operations.
pub type Result<T> = std::result::Result<T, MessengerError>;

/// Current time as epoch seconds (0 on clock errors).
pub(crate) fn epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
