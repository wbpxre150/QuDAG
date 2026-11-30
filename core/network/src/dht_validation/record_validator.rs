//! Record type identification and validation rules for DHT records.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use libp2p::kad::{Record, RecordKey};
use libp2p::kad::store::{MemoryStore, RecordStore};

use super::validation_error::{ValidationError, ValidationResult};
use super::validation_metrics::ValidationMetrics;
use super::{
    DARK_DOMAIN_RECORD_PREFIX, PEER_ID_INDEX_RECORD_PREFIX, TOMBSTONE_RECORD_PREFIX,
};
use crate::dark_resolver::{
    DarkDomainRecord, DarkDomainRemovalRecord, DarkResolver, PeerIdIndexRecord,
};

/// Record type identified by the 1-byte prefix on a serialized DHT value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordType {
    /// `0x01` — serialized `DarkDomainRecord`
    DarkDomain,
    /// `0x02` — serialized `PeerIdIndexRecord`
    PeerIdIndex,
    /// `0x03` — serialized `DarkDomainRemovalRecord` (tombstone)
    RemovalTombstone,
    /// Anything else (unknown or unprefixed)
    Other,
}

/// Helper struct for record validation
pub struct RecordValidator {
    /// Metrics collector
    metrics: Arc<ValidationMetrics>,
}

/// Parse a prefixed DarkDomainRecord from the stored value, if any.
fn parse_dark_prefixed(value: &[u8]) -> Option<DarkDomainRecord> {
    if value.first() != Some(&DARK_DOMAIN_RECORD_PREFIX) {
        return None;
    }
    bincode::deserialize(&value[1..]).ok()
}

/// Parse a prefixed PeerIdIndexRecord from the stored value, if any.
fn parse_index_prefixed(value: &[u8]) -> Option<PeerIdIndexRecord> {
    if value.first() != Some(&PEER_ID_INDEX_RECORD_PREFIX) {
        return None;
    }
    bincode::deserialize(&value[1..]).ok()
}

/// Extract the signing key of a stored record (dark, index, or tombstone).
fn extract_owner_key(value: &[u8]) -> Option<Vec<u8>> {
    match value.first() {
        Some(&DARK_DOMAIN_RECORD_PREFIX) => {
            parse_dark_prefixed(value).map(|r| r.signing_public_key)
        }
        Some(&PEER_ID_INDEX_RECORD_PREFIX) => {
            parse_index_prefixed(value).map(|r| r.signing_public_key)
        }
        Some(&TOMBSTONE_RECORD_PREFIX) => {
            bincode::deserialize::<DarkDomainRemovalRecord>(&value[1..])
                .ok()
                .map(|r| r.signing_public_key)
        }
        _ => None,
    }
}

/// Truncate a key to a short hex prefix for error messages.
fn hex8(key: &[u8]) -> String {
    key.iter().take(8).map(|b| format!("{:02x}", b)).collect()
}

fn now_secs() -> u64 {
    crate::dark_resolver::unix_now_secs()
}

impl RecordValidator {
    pub fn new(metrics: Arc<ValidationMetrics>) -> Self {
        Self { metrics }
    }

    /// Identify the record type by the 1-byte prefix on the serialized value.
    pub fn identify(&self, value: &[u8]) -> RecordType {
        match value.first() {
            Some(&DARK_DOMAIN_RECORD_PREFIX) => RecordType::DarkDomain,
            Some(&PEER_ID_INDEX_RECORD_PREFIX) => RecordType::PeerIdIndex,
            Some(&TOMBSTONE_RECORD_PREFIX) => RecordType::RemovalTombstone,
            _ => RecordType::Other,
        }
    }

    /// Validate a serialized record (already identified as `DarkDomain`).
    ///
    /// Checks: ML-DSA signature, expiry, exclusive domain ownership.
    fn validate_dark_domain(&self, record: &Record, inner: &MemoryStore) -> ValidationResult<()> {
        let parsed = parse_dark_prefixed(&record.value)
            .ok_or_else(|| ValidationError::DeserializationError("dark domain record".into()))?;

        // (a) key parity: the record key must be the single shared derivation
        // of the record's domain (the same derivation the resolver write and
        // read paths use), so a record cannot be planted under a foreign key.
        let derived_key = RecordKey::new(&DarkResolver::domain_to_dht_key(&parsed.domain));
        if record.key != derived_key {
            return Err(ValidationError::DomainKeyMismatch);
        }

        // (c) ML-DSA signature verification
        parsed.verify_signature().map_err(|e| {
            self.metrics.signature_failures.fetch_add(1, Ordering::Relaxed);
            ValidationError::InvalidSignature(e.to_string())
        })?;

        // (d) expiry
        if parsed.is_expired() {
            self.metrics.expired_records.fetch_add(1, Ordering::Relaxed);
            return Err(ValidationError::RecordExpired {
                expired_at: parsed.expires_at,
                current_time: now_secs(),
            });
        }

        // (e) exclusive ownership: existing record under the same key must share the owner key.
        // A stored tombstone counts as owned by its signer (a removed key stays
        // locked to the removal signer until TTL, so it cannot be claimed by a
        // third party).
        if let Some(existing_cow) = inner.get(&record.key) {
            let existing = existing_cow.into_owned();
            if let Some(existing_owner) = extract_owner_key(&existing.value) {
                if existing_owner != parsed.signing_public_key {
                    self.metrics.ownership_conflicts.fetch_add(1, Ordering::Relaxed);
                    return Err(ValidationError::DomainOwnershipConflict {
                        existing_key: hex8(&existing_owner),
                        new_key: hex8(&parsed.signing_public_key),
                    });
                }
            }
        }

        Ok(())
    }

    /// Validate a serialized record (already identified as `PeerIdIndex`).
    ///
    /// Checks: ML-DSA signature, one-domain-per-PeerId, consistency with the
    /// domain record (when present).
    fn validate_peer_id_index(&self, record: &Record, inner: &MemoryStore) -> ValidationResult<()> {
        let parsed = parse_index_prefixed(&record.value)
            .ok_or_else(|| ValidationError::DeserializationError("peer id index record".into()))?;

        // (a) key parity: the record key must be the single shared derivation
        // of the peer-index key for the record's PeerId (the same derivation
        // the resolver write and read paths use).
        let derived_key = RecordKey::new(&DarkResolver::peer_id_to_dht_key(&parsed.peer_id));
        if record.key != derived_key {
            return Err(ValidationError::IndexKeyMismatch);
        }

        // (c) ML-DSA signature verification
        parsed.verify_signature().map_err(|e| {
            self.metrics.signature_failures.fetch_add(1, Ordering::Relaxed);
            ValidationError::InvalidSignature(e.to_string())
        })?;

        // (e) one domain per PeerId: existing index record under the same key
        // must carry the same domain
        if let Some(existing_cow) = inner.get(&record.key) {
            let existing = existing_cow.into_owned();
            if let Some(existing_index) = parse_index_prefixed(&existing.value) {
                if existing_index.domain != parsed.domain {
                    self.metrics.peer_id_conflicts.fetch_add(1, Ordering::Relaxed);
                    return Err(ValidationError::PeerIdAlreadyHasDomain {
                        peer_id: parsed.peer_id.to_string(),
                        existing_domain: existing_index.domain,
                    });
                }
            }
        }

        // Consistency: the domain record (when present) must share the owner key and PeerId
        let domain_key = RecordKey::new(&DarkResolver::domain_to_dht_key(&parsed.domain));
        if let Some(domain_cow) = inner.get(&domain_key) {
            let domain_rec = domain_cow.into_owned();
            if let Some(domain_dark) = parse_dark_prefixed(&domain_rec.value) {
                if domain_dark.signing_public_key != parsed.signing_public_key
                    || domain_dark.owner_id != parsed.peer_id
                {
                    return Err(ValidationError::InconsistentPeerIdIndex);
                }
            }
        }

        Ok(())
    }

    /// Validate a serialized record (already identified as `RemovalTombstone`).
    ///
    /// Checks: ML-DSA signature, key match with the record it removes, owner
    /// match with the existing record's owner.
    fn validate_tombstone(&self, record: &Record, inner: &MemoryStore) -> ValidationResult<()> {
        let payload = record
            .value
            .get(1..)
            .ok_or_else(|| ValidationError::DeserializationError("tombstone record".into()))?;
        let parsed = bincode::deserialize::<DarkDomainRemovalRecord>(payload)
            .map_err(|e| ValidationError::DeserializationError(format!("tombstone record: {e}")))?;

        // (c) ML-DSA signature verification (over BLAKE3 of the fields)
        parsed.verify_signature().map_err(|e| {
            self.metrics.signature_failures.fetch_add(1, Ordering::Relaxed);
            ValidationError::InvalidSignature(e.to_string())
        })?;

        // The tombstone's domain key must match the record being removed
        if record.key.to_vec() != parsed.domain_key {
            return Err(ValidationError::TombstoneKeyMismatch);
        }

        // The tombstone owner must match the existing record's owner
        let existing = inner.get(&record.key).map(|cow| cow.into_owned());
        let Some(existing) = existing else {
            return Err(ValidationError::TombstoneOwnerMismatch);
        };
        let Some(owner_key) = extract_owner_key(&existing.value) else {
            return Err(ValidationError::TombstoneOwnerMismatch);
        };
        if owner_key != parsed.signing_public_key {
            return Err(ValidationError::TombstoneOwnerMismatch);
        }

        Ok(())
    }

    /// Validate a serialized record (already identified as a dark-family type).
    pub fn validate(&self, record: &Record, inner: &MemoryStore) -> ValidationResult<()> {
        match self.identify(&record.value) {
            RecordType::DarkDomain => self.validate_dark_domain(record, inner),
            RecordType::PeerIdIndex => self.validate_peer_id_index(record, inner),
            RecordType::RemovalTombstone => self.validate_tombstone(record, inner),
            RecordType::Other => Err(ValidationError::UnsupportedRecordType),
        }
    }
}
