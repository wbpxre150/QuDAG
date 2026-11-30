//! Validation errors for DHT record validation.

use thiserror::Error;

/// Errors that occur during DHT record validation
#[derive(Error, Debug, Clone)]
pub enum ValidationError {
    #[error("Record signature verification failed: {0}")]
    InvalidSignature(String),

    #[error("Domain already owned by different key. Existing: {existing_key}, Attempted: {new_key}")]
    DomainOwnershipConflict {
        existing_key: String,
        new_key: String,
    },

    #[error("PeerId {peer_id} already has registered domain: {existing_domain}")]
    PeerIdAlreadyHasDomain {
        peer_id: String,
        existing_domain: String,
    },

    #[error("Record has expired. Expired at: {expired_at}, Current time: {current_time}")]
    RecordExpired {
        expired_at: u64,
        current_time: u64,
    },

    #[error("Invalid domain format: {0}")]
    InvalidDomainFormat(String),

    #[error("Record deserialization failed: {0}")]
    DeserializationError(String),

    #[error("Record type not recognized or not supported")]
    UnsupportedRecordType,

    #[error("Record size exceeds maximum allowed: {size} > {max_size}")]
    RecordTooLarge { size: usize, max_size: usize },

    #[error("PeerId index record inconsistent with domain record")]
    InconsistentPeerIdIndex,

    #[error("PeerId index record key does not match the derived key for its PeerId")]
    IndexKeyMismatch,

    #[error("Dark domain record key does not match the derived key for its domain")]
    DomainKeyMismatch,

    #[error("Tombstone key does not match the record key")]
    TombstoneKeyMismatch,

    #[error("Tombstone signing key does not match existing record owner")]
    TombstoneOwnerMismatch,

    #[error("Storage capacity exceeded: {0}")]
    StorageCapacityExceeded(String),

    #[error("Internal storage error: {0}")]
    InternalError(String),
}

impl ValidationError {
    /// Check if error is recoverable (temporary issue vs. permanent rejection)
    pub fn is_recoverable(&self) -> bool {
        matches!(
            self,
            ValidationError::StorageCapacityExceeded(_) | ValidationError::InternalError(_)
        )
    }

    /// Get error category for metrics
    pub fn category(&self) -> &'static str {
        match self {
            ValidationError::InvalidSignature(_) => "invalid_signature",
            ValidationError::DomainOwnershipConflict { .. } => "ownership_conflict",
            ValidationError::PeerIdAlreadyHasDomain { .. } => "peer_id_conflict",
            ValidationError::RecordExpired { .. } => "expired",
            ValidationError::InvalidDomainFormat(_) => "invalid_format",
            ValidationError::DeserializationError(_) => "deserialization_error",
            ValidationError::UnsupportedRecordType => "unsupported_type",
            ValidationError::RecordTooLarge { .. } => "too_large",
            ValidationError::InconsistentPeerIdIndex => "inconsistent_index",
            ValidationError::IndexKeyMismatch => "index_key_mismatch",
            ValidationError::DomainKeyMismatch => "domain_key_mismatch",
            ValidationError::TombstoneKeyMismatch => "tombstone_key_mismatch",
            ValidationError::TombstoneOwnerMismatch => "tombstone_owner_mismatch",
            ValidationError::StorageCapacityExceeded(_) => "capacity_exceeded",
            ValidationError::InternalError(_) => "internal_error",
        }
    }
}

/// Result type for validation operations
pub type ValidationResult<T> = Result<T, ValidationError>;
