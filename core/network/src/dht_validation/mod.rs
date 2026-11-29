//! DHT record validation for `.dark` address records.
//!
//! This module enforces record integrity and exclusive `.dark` ownership at
//! the store level. A [`ValidatingRecordStore`] (wrapping `MemoryStore` in a
//! `Mutex`) is installed as the swarm's kademlia store.

pub mod validation_error;
pub mod validation_metrics;
pub mod record_validator;
pub mod validating_store;

pub use validation_error::{ValidationError, ValidationResult};
pub use validation_metrics::ValidationMetrics;
pub use record_validator::{RecordType, RecordValidator};
pub use validating_store::{ValidationConfig, ValidatingRecordStore};

/// 1-byte type prefix identifying a serialized `DarkDomainRecord` in a DHT value
pub const DARK_DOMAIN_RECORD_PREFIX: u8 = 0x01;
/// 1-byte type prefix identifying a serialized `PeerIdIndexRecord` in a DHT value
pub const PEER_ID_INDEX_RECORD_PREFIX: u8 = 0x02;
/// 1-byte type prefix identifying a serialized `DarkDomainRemovalRecord` (tombstone) in a DHT value
pub const TOMBSTONE_RECORD_PREFIX: u8 = 0x03;
