//! Validating record store enforcing record integrity and exclusive `.dark` ownership.

use std::borrow::Cow;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use libp2p::kad::{
    store::{Error as StoreError, MemoryStore, RecordStore},
    ProviderRecord, Record, RecordKey,
};
use libp2p::multiaddr::{Multiaddr, Protocol};
use libp2p::PeerId as LibP2PPeerId;
use tracing::warn;

use super::record_validator::{RecordType, RecordValidator};
use super::validation_error::ValidationError;
use super::validation_metrics::ValidationMetrics;
use super::TOMBSTONE_RECORD_PREFIX;

/// A `RecordStore` that validates `.dark` records before storing them.
///
/// Validation happens synchronously inside `put` and blocks the kad behaviour
/// event loop for the duration of the check. All non-`.dark` records are
/// accepted (unless `reject_unknown_types` is set).
pub struct ValidatingRecordStore {
    /// Inner store for actual storage
    inner: Mutex<MemoryStore>,

    /// Record validator
    validator: RecordValidator,

    /// Validation metrics
    metrics: Arc<ValidationMetrics>,

    /// Configuration
    config: ValidationConfig,
}

/// Configuration for validation behavior
#[derive(Debug, Clone)]
pub struct ValidationConfig {
    /// Enable validation (can be disabled for testing)
    pub enabled: bool,

    /// Validate dark address records specifically
    pub validate_dark_addresses: bool,

    /// Reject unknown record types
    pub reject_unknown_types: bool,

    /// Maximum record size in bytes
    pub max_record_size: usize,

    /// Strict mode: reject all validation errors (vs. warn and accept)
    pub strict_mode: bool,

    /// Maximum number of distinct providers per key
    pub max_providers_per_key: usize,
}

impl Default for ValidationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            validate_dark_addresses: true,
            reject_unknown_types: true,
            max_record_size: 10_000,
            strict_mode: true,
            max_providers_per_key: 8,
        }
    }
}

/// Map validation errors onto `kad::store::Error` (lossy, as accepted by the reference).
fn map_validation_error(e: &ValidationError) -> StoreError {
    match e {
        ValidationError::RecordTooLarge { .. } => StoreError::ValueTooLarge,
        _ => StoreError::MaxRecords,
    }
}

/// A provider address must be a plausible LISTEN address: a dialable host
/// (IP or DNS name) followed by a ported transport — /tcp/<port> (with an
/// optional /ws or /wss layer) or /udp/<port> with /quic or /quic-v1 — plus
/// optional trailing identity / relay components (/p2p/<id>,
/// /p2p-circuit). Loopback and private ranges are allowed (tests and LAN
/// deployments use them); unspecified addresses (0.0.0.0 / ::), port 0, and
/// non-dialable transports (relay, unix, memory) are rejected.
fn is_plausible_provider_address(addr: &Multiaddr) -> bool {
    let mut components = addr.iter().peekable();
    let host_ok = match components.next() {
        Some(Protocol::Ip4(ip)) => !ip.is_unspecified(),
        Some(Protocol::Ip6(ip)) => !ip.is_unspecified(),
        Some(Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_)) => true,
        _ => false,
    };
    if !host_ok {
        return false;
    }
    let over_tcp = match components.next() {
        Some(Protocol::Tcp(port)) if port != 0 => true,
        Some(Protocol::Udp(port)) if port != 0 => false,
        _ => return false,
    };
    // Optional layered transport: ws/wss over tcp; quic/quic-v1 is required
    // over udp (raw UDP is not a listen address).
    if over_tcp {
        if matches!(
            components.peek(),
            Some(Protocol::Ws(_)) | Some(Protocol::Wss(_))
        ) {
            components.next();
        }
    } else {
        match components.peek() {
            Some(Protocol::Quic) | Some(Protocol::QuicV1) => {
                components.next();
            }
            _ => return false,
        }
    }
    // Optional trailing identity / relay components only.
    components.all(|c| matches!(c, Protocol::P2p(_) | Protocol::P2pCircuit))
}

impl ValidatingRecordStore {
    /// Create a new validating record store
    pub fn new(peer_id: LibP2PPeerId) -> Self {
        Self::with_config(peer_id, ValidationConfig::default())
    }

    /// Create with custom configuration
    pub fn with_config(peer_id: LibP2PPeerId, config: ValidationConfig) -> Self {
        let metrics = Arc::new(ValidationMetrics::default());
        Self {
            inner: Mutex::new(MemoryStore::new(peer_id)),
            validator: RecordValidator::new(metrics.clone()),
            metrics,
            config,
        }
    }

    /// Get metrics reference
    pub fn metrics(&self) -> Arc<ValidationMetrics> {
        self.metrics.clone()
    }

    /// Get current configuration
    pub fn config(&self) -> &ValidationConfig {
        &self.config
    }

    /// Check if validation is enabled
    pub fn is_validation_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Validate a record before storing
    fn validate_record(&self, record: &Record) -> Result<(), ValidationError> {
        // (a) size cap
        if record.value.len() > self.config.max_record_size {
            return Err(ValidationError::RecordTooLarge {
                size: record.value.len(),
                max_size: self.config.max_record_size,
            });
        }

        // (b) type identification
        match self.validator.identify(&record.value) {
            RecordType::Other => {
                self.metrics.other_records.fetch_add(1, Ordering::Relaxed);
                if self.config.reject_unknown_types {
                    Err(ValidationError::UnsupportedRecordType)
                } else {
                    Ok(())
                }
            }
            RecordType::DarkDomain => {
                self.metrics.dark_domain_records.fetch_add(1, Ordering::Relaxed);
                if !self.config.validate_dark_addresses {
                    return Ok(());
                }
                let inner = self.inner.lock().unwrap();
                self.validator.validate(record, &inner)
            }
            RecordType::PeerIdIndex => {
                self.metrics.peer_id_index_records.fetch_add(1, Ordering::Relaxed);
                if !self.config.validate_dark_addresses {
                    return Ok(());
                }
                let inner = self.inner.lock().unwrap();
                self.validator.validate(record, &inner)
            }
            RecordType::RemovalTombstone => {
                self.metrics.tombstone_records.fetch_add(1, Ordering::Relaxed);
                if !self.config.validate_dark_addresses {
                    return Ok(());
                }
                let inner = self.inner.lock().unwrap();
                self.validator.validate(record, &inner)
            }
        }
    }
}

impl RecordStore for ValidatingRecordStore {
    type RecordsIter<'a> = std::vec::IntoIter<Cow<'a, Record>>;
    type ProvidedIter<'a> = std::vec::IntoIter<Cow<'a, ProviderRecord>>;

    fn put(&mut self, record: Record) -> Result<(), StoreError> {
        // Skip validation if disabled
        if !self.config.enabled {
            return self.inner.lock().unwrap().put(record);
        }

        // Validate record
        let start = Instant::now();
        self.metrics.record_validation();
        let result = self.validate_record(&record);
        let elapsed = start.elapsed().as_micros() as u64;
        self.metrics.record_validation_time(elapsed);

        match result {
            Ok(()) => {
                self.metrics.record_success();
                self.inner.lock().unwrap().put(record)
            }
            Err(e) => {
                self.metrics.record_failure(e.category());
                if self.config.strict_mode {
                    warn!("Rejecting DHT record [{}]: {}", e.category(), e);
                    Err(map_validation_error(&e))
                } else {
                    warn!("DHT record validation failed (permissive mode): {}", e);
                    self.inner.lock().unwrap().put(record)
                }
            }
        }
    }

    fn get(&self, key: &RecordKey) -> Option<Cow<'_, Record>> {
        let inner = self.inner.lock().unwrap();
        let cow = inner.get(key)?;
        let owned = cow.into_owned();
        // A tombstone hit is treated as absent
        if owned.value.first() == Some(&TOMBSTONE_RECORD_PREFIX) {
            return None;
        }
        Some(Cow::Owned(owned))
    }

    fn remove(&mut self, key: &RecordKey) {
        // Plain remove is internal (local expiry/republish jobs); the
        // credential-checked removal is the signed tombstone path in `put`.
        self.inner.lock().unwrap().remove(key);
    }

    fn records(&self) -> Self::RecordsIter<'_> {
        let inner = self.inner.lock().unwrap();
        let records: Vec<Cow<'_, Record>> = inner
            .records()
            .map(|cow| Cow::Owned(cow.into_owned()))
            .collect();
        records.into_iter()
    }

    fn add_provider(&mut self, record: ProviderRecord) -> Result<(), StoreError> {
        // (a) DHT keys are 32-byte BLAKE3 hashes; reject anything else.
        if record.key.as_ref().len() != 32 {
            warn!(
                "rejecting provider record: key must be 32 bytes, got {}",
                record.key.as_ref().len()
            );
            return Err(StoreError::ValueTooLarge);
        }

        // (b) Addresses must be non-empty and every one plausible.
        if record.addresses.is_empty() {
            warn!("rejecting provider record: empty provider address list");
            return Err(StoreError::ValueTooLarge);
        }
        if let Some(addr) = record
            .addresses
            .iter()
            .find(|addr| !is_plausible_provider_address(addr))
        {
            warn!("rejecting provider record: implausible provider address {addr}");
            return Err(StoreError::ValueTooLarge);
        }

        // (c) Cap distinct providers per key; re-announcements always pass.
        let mut inner = self.inner.lock().unwrap();
        let existing = inner.providers(&record.key);
        let is_existing = existing.iter().any(|r| r.provider == record.provider);
        if !is_existing && existing.len() >= self.config.max_providers_per_key {
            warn!(
                "rejecting provider record: provider cap of {} exceeded for key",
                self.config.max_providers_per_key
            );
            return Err(StoreError::MaxProvidedKeys);
        }
        inner.add_provider(record)
    }

    fn providers(&self, key: &RecordKey) -> Vec<ProviderRecord> {
        self.inner.lock().unwrap().providers(key)
    }

    fn provided(&self) -> Self::ProvidedIter<'_> {
        let inner = self.inner.lock().unwrap();
        let provided: Vec<Cow<'_, ProviderRecord>> = inner
            .provided()
            .map(|cow| Cow::Owned(cow.into_owned()))
            .collect();
        provided.into_iter()
    }

    fn remove_provider(&mut self, key: &RecordKey, provider: &LibP2PPeerId) {
        self.inner.lock().unwrap().remove_provider(key, provider);
    }
}
