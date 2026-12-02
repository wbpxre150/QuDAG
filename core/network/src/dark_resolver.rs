use blake3::Hasher;
use bs58;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

// Import crypto primitives from the crypto module
use qudag_crypto::ml_dsa::{MlDsaError, MlDsaKeyPair, MlDsaPublicKey};
use qudag_crypto::ml_kem::MlKem768;

use crate::dht_validation::{DARK_DOMAIN_RECORD_PREFIX, PEER_ID_INDEX_RECORD_PREFIX, TOMBSTONE_RECORD_PREFIX};
use crate::types::NetworkAddress;
use crate::types::PeerId;

/// Return the current Unix epoch seconds, treating a pre-epoch clock as epoch
/// (0) and warning once per process.
///
/// A clock that reads before the Unix epoch is treated as epoch rather than
/// panicking; a warning is logged once to keep the condition visible.
pub(crate) fn unix_now_secs() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs(),
        Err(_) => {
            use std::sync::atomic::{AtomicBool, Ordering};
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                tracing::warn!("system clock is before Unix epoch; treating time as epoch");
            }
            0
        }
    }
}

/// Errors that can occur during dark domain operations
#[derive(Error, Debug)]
pub enum DarkResolverError {
    #[error("Domain name already registered")]
    DomainExists,
    #[error("Domain not found")]
    DomainNotFound,
    #[error("Invalid domain name format")]
    InvalidDomain,
    #[error("Cryptographic operation failed: {0}")]
    CryptoError(String),
    #[error("Domain record access error")]
    StorageError,
    #[error("Domain has expired")]
    DomainExpired,
    #[error("Invalid signature")]
    InvalidSignature,
    #[error("Record domain mismatch: expected {expected}, got {actual}")]
    DomainMismatch { expected: String, actual: String },
    #[error("Address generation failed: {0}")]
    AddressGenerationError(String),
    #[error("DHT operation failed: {0}")]
    DhtError(String),
    #[error("ML-DSA error: {0}")]
    MlDsaError(#[from] MlDsaError),
}

/// What the local cache says about an existing registration for a domain.
///
/// Registration uses this to decide what a `DomainExists` failure actually
/// means (see [`DarkResolver::existing_registration`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExistingRegistration {
    /// The domain is not in the local cache.
    Absent,
    /// Cached under the same signing key: a re-registration.
    SameKey,
    /// Cached under a different signing key: the record is owned by that key.
    OtherKey,
    /// Cached but expired: not a live registration, safe to republish.
    Expired,
}

/// A resolved dark domain record with quantum-resistant signatures
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DarkDomainRecord {
    /// Full .dark domain name (e.g., "mynode.dark"); bound to the DHT key
    pub domain: String,
    /// ML-DSA public key for signature verification
    pub signing_public_key: Vec<u8>,
    /// ML-KEM public key for encryption
    pub encryption_public_key: Vec<u8>,
    /// Network addresses (can have multiple)
    pub addresses: Vec<NetworkAddress>,
    /// Human-readable alias
    pub alias: Option<String>,
    /// Time-to-live in seconds
    pub ttl: u32,
    /// Registration timestamp
    pub registered_at: u64,
    /// Expiration timestamp
    pub expires_at: u64,
    /// Owner's PeerId
    pub owner_id: PeerId,
    /// Full LibP2P PeerId for network routing (multihash format)
    pub libp2p_peer_id: Vec<u8>,
    /// Record signature using ML-DSA
    pub signature: Vec<u8>,
    /// Additional metadata
    pub metadata: HashMap<String, String>,
}

/// Dark address derived from ML-DSA public key
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DarkAddress {
    /// The .dark address (base58 encoded hash)
    pub address: String,
    /// Full domain name (e.g., "mynode.dark")
    pub domain: String,
}

/// Address book entry for human-readable names
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AddressBookEntry {
    /// Human-readable name
    pub name: String,
    /// Associated dark address
    pub dark_address: DarkAddress,
    /// Optional notes
    pub notes: Option<String>,
    /// Added timestamp
    pub added_at: u64,
}

impl DarkDomainRecord {
    /// Create a new domain record
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        signing_keypair: &MlDsaKeyPair,
        encryption_public_key: Vec<u8>,
        addresses: Vec<NetworkAddress>,
        alias: Option<String>,
        ttl: u32,
        owner_id: PeerId,
        libp2p_peer_id: Vec<u8>,
        domain: String,
    ) -> Result<Self, DarkResolverError> {
        let now = unix_now_secs();

        let mut record = Self {
            domain,
            signing_public_key: signing_keypair.public_key().to_vec(),
            encryption_public_key,
            addresses,
            alias,
            ttl,
            registered_at: now,
            expires_at: now + ttl as u64,
            owner_id,
            libp2p_peer_id,
            signature: vec![],
            metadata: HashMap::new(),
        };

        // Sign the record
        record.sign(signing_keypair)?;
        Ok(record)
    }

    /// Sign the record with ML-DSA
    pub fn sign(&mut self, keypair: &MlDsaKeyPair) -> Result<(), DarkResolverError> {
        let mut rng = rand::thread_rng();
        let message = self.to_signable_bytes()?;
        self.signature = keypair
            .sign(&message, &mut rng)
            .map_err(DarkResolverError::MlDsaError)?;
        Ok(())
    }

    /// Verify the record's signature
    pub fn verify_signature(&self) -> Result<(), DarkResolverError> {
        let public_key = MlDsaPublicKey::from_bytes(&self.signing_public_key)
            .map_err(DarkResolverError::MlDsaError)?;
        let message = self.to_signable_bytes()?;
        public_key
            .verify(&message, &self.signature)
            .map_err(|_| DarkResolverError::InvalidSignature)?;
        Ok(())
    }

    /// Convert record to bytes for signing (excludes signature field)
    fn to_signable_bytes(&self) -> Result<Vec<u8>, DarkResolverError> {
        let mut hasher = Hasher::new();
        // The domain is part of the signed material: without it, a validly
        // signed record could be relabelled to another domain and planted at
        // that domain's DHT key.
        hasher.update(&(self.domain.len() as u32).to_le_bytes());
        hasher.update(self.domain.as_bytes());
        hasher.update(&self.signing_public_key);
        hasher.update(&self.encryption_public_key);
        for addr in &self.addresses {
            hasher.update(
                &bincode::serialize(addr)
                    .map_err(|e| DarkResolverError::CryptoError(e.to_string()))?,
            );
        }
        if let Some(alias) = &self.alias {
            hasher.update(alias.as_bytes());
        }
        hasher.update(&self.ttl.to_le_bytes());
        hasher.update(&self.registered_at.to_le_bytes());
        hasher.update(&self.expires_at.to_le_bytes());
        hasher.update(
            &bincode::serialize(&self.owner_id)
                .map_err(|e| DarkResolverError::CryptoError(e.to_string()))?,
        );
        hasher.update(&self.libp2p_peer_id);
        Ok(hasher.finalize().as_bytes().to_vec())
    }

    /// Check if the record has expired
    pub fn is_expired(&self) -> bool {
        let now = unix_now_secs();
        now > self.expires_at
    }
}

/// PeerId index record for enforcing one domain per PeerId
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerIdIndexRecord {
    /// The PeerId that owns this domain
    pub peer_id: PeerId,
    /// The registered domain name
    pub domain: String,
    /// Signing public key that registered this (for verification)
    pub signing_public_key: Vec<u8>,
    /// Registration timestamp
    pub registered_at: u64,
    /// Record signature (signed by the same keypair as DarkDomainRecord)
    pub signature: Vec<u8>,
    /// Record version for future compatibility
    pub version: u8,
}

impl PeerIdIndexRecord {
    /// Create and sign a new PeerIdIndexRecord
    pub fn new(
        peer_id: PeerId,
        domain: String,
        signing_keypair: &MlDsaKeyPair,
    ) -> Result<Self, DarkResolverError> {
        let now = unix_now_secs();

        let mut record = Self {
            peer_id,
            domain,
            signing_public_key: signing_keypair.public_key().to_vec(),
            registered_at: now,
            signature: vec![],
            version: 1,
        };

        record.sign(signing_keypair)?;
        Ok(record)
    }

    /// Sign the record with ML-DSA
    fn sign(&mut self, keypair: &MlDsaKeyPair) -> Result<(), DarkResolverError> {
        let mut rng = rand::thread_rng();
        let message = self.to_signable_bytes()?;
        self.signature = keypair
            .sign(&message, &mut rng)
            .map_err(DarkResolverError::MlDsaError)?;
        Ok(())
    }

    /// Convert to signable bytes (excludes signature field)
    pub fn to_signable_bytes(&self) -> Result<Vec<u8>, DarkResolverError> {
        let mut hasher = Hasher::new();
        hasher.update(
            &bincode::serialize(&self.peer_id)
                .map_err(|e| DarkResolverError::CryptoError(e.to_string()))?,
        );
        hasher.update(self.domain.as_bytes());
        hasher.update(&self.signing_public_key);
        hasher.update(&self.registered_at.to_le_bytes());
        hasher.update(&[self.version]);
        Ok(hasher.finalize().as_bytes().to_vec())
    }

    /// Verify the record signature
    pub fn verify_signature(&self) -> Result<(), DarkResolverError> {
        let public_key = MlDsaPublicKey::from_bytes(&self.signing_public_key)
            .map_err(DarkResolverError::MlDsaError)?;
        let message = self.to_signable_bytes()?;
        public_key
            .verify(&message, &self.signature)
            .map_err(DarkResolverError::MlDsaError)?;
        Ok(())
    }
}

/// Removal tombstone for a `.dark` domain record.
///
/// Plain `RecordStore::remove` has no credential channel, so removal is
/// expressed as a signed tombstone record stored under the same DHT key with
/// the tombstone type prefix (`0x03`). The store accepts a tombstone only when
/// the tombstone's key matches the existing record's key and its
/// `signing_public_key` equals the existing record owner's key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DarkDomainRemovalRecord {
    /// The DHT key of the domain record being removed
    pub domain_key: [u8; 32],
    /// Signing public key that authorized the removal
    pub signing_public_key: Vec<u8>,
    /// Removal timestamp
    pub timestamp: u64,
    /// ML-DSA signature over BLAKE3 of the fields
    pub signature: Vec<u8>,
}

impl DarkDomainRemovalRecord {
    /// Create and sign a new removal tombstone
    pub fn new(
        domain_key: [u8; 32],
        signing_keypair: &MlDsaKeyPair,
        timestamp: u64,
    ) -> Result<Self, DarkResolverError> {
        let mut record = Self {
            domain_key,
            signing_public_key: signing_keypair.public_key().to_vec(),
            timestamp,
            signature: vec![],
        };
        record.sign(signing_keypair)?;
        Ok(record)
    }

    /// Sign the record with ML-DSA
    fn sign(&mut self, keypair: &MlDsaKeyPair) -> Result<(), DarkResolverError> {
        let mut rng = rand::thread_rng();
        let message = self.to_signable_bytes()?;
        self.signature = keypair
            .sign(&message, &mut rng)
            .map_err(DarkResolverError::MlDsaError)?;
        Ok(())
    }

    /// Convert to signable bytes (BLAKE3 over the fields, excludes signature)
    pub fn to_signable_bytes(&self) -> Result<Vec<u8>, DarkResolverError> {
        let mut hasher = Hasher::new();
        hasher.update(&self.domain_key);
        hasher.update(&self.signing_public_key);
        hasher.update(&self.timestamp.to_le_bytes());
        Ok(hasher.finalize().as_bytes().to_vec())
    }

    /// Verify the record signature
    pub fn verify_signature(&self) -> Result<(), DarkResolverError> {
        let public_key = MlDsaPublicKey::from_bytes(&self.signing_public_key)
            .map_err(DarkResolverError::MlDsaError)?;
        let message = self.to_signable_bytes()?;
        public_key
            .verify(&message, &self.signature)
            .map_err(DarkResolverError::MlDsaError)?;
        Ok(())
    }
}

/// Dark domain resolver that manages .dark domain registrations and lookups
pub struct DarkResolver {
    /// Thread-safe storage for domain records
    domains: Arc<RwLock<HashMap<String, DarkDomainRecord>>>,
    /// Address book for human-readable names
    address_book: Arc<RwLock<HashMap<String, AddressBookEntry>>>,
    /// Reverse lookup: dark address -> domain name
    reverse_lookup: Arc<RwLock<HashMap<String, String>>>,
    /// DHT client for distributed storage (placeholder)
    dht_client: Option<Arc<dyn DhtClient>>,
}

/// Trait for DHT client operations
pub trait DhtClient: Send + Sync {
    /// Store a value in the DHT
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), DarkResolverError>;
    /// Retrieve a value from the DHT
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, DarkResolverError>;
    /// Retrieve a value from the DHT resolving only on a remote hit
    /// (libp2p-kad 0.49 `get_record` answers local-first; implementations
    /// must ignore `peer == None` local-store hits). Required so no adapter
    /// can silently fall back to a local-only read.
    fn get_remote(&self, key: &[u8]) -> Result<Option<Vec<u8>>, DarkResolverError>;
    /// Remove a value from the DHT
    fn remove(&self, key: &[u8]) -> Result<(), DarkResolverError>;
}

/// Bounded remote read-back: poll `dht.get_remote` until the record is
/// retrievable from the network (or the local store, which the remote-only
/// `get_remote` ignores) or the 10 s deadline expires. If every attempt
/// returned `Err` (dead DHT, adapter timeout), the last error is returned at
/// the deadline instead of the caller-supplied "not retrievable" message, so
/// real failures are not masked. Transient `None`/`Err` results are retried at
/// 200 ms intervals; the sleep yields the worker via `block_in_place` when a
/// multi-thread runtime is current (so it can spawn a replacement worker),
/// else it is a plain thread sleep.
fn read_back_remote(
    dht: &Arc<dyn DhtClient>,
    key: &[u8],
    error_message: &str,
) -> Result<Vec<u8>, DarkResolverError> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last_error: Option<DarkResolverError> = None;
    let mut saw_ok = false;
    loop {
        match dht.get_remote(key) {
            Ok(Some(v)) => return Ok(v),
            Ok(None) => saw_ok = true,
            Err(e) => last_error = Some(e),
        }
        if Instant::now() >= deadline {
            // Every attempt errored (dead DHT, adapter timeout): surface the
            // real error instead of the generic not-retrievable message.
            if !saw_ok {
                if let Some(e) = last_error {
                    return Err(e);
                }
            }
            return Err(DarkResolverError::DhtError(error_message.to_string()));
        }
        // Yield the worker so the runtime can spawn a replacement (mirrors
        // dht_client.rs `require_multi_thread_runtime`); plain sleep otherwise.
        match tokio::runtime::Handle::try_current() {
            Ok(handle)
                if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread =>
            {
                tokio::task::block_in_place(|| std::thread::sleep(Duration::from_millis(200)))
            }
            _ => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

impl Default for DarkResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl DarkResolver {
    /// Creates a new dark domain resolver
    pub fn new() -> Self {
        Self {
            domains: Arc::new(RwLock::new(HashMap::new())),
            address_book: Arc::new(RwLock::new(HashMap::new())),
            reverse_lookup: Arc::new(RwLock::new(HashMap::new())),
            dht_client: None,
        }
    }

    /// Create a resolver with DHT client
    pub fn with_dht(dht_client: Arc<dyn DhtClient>) -> Self {
        Self {
            domains: Arc::new(RwLock::new(HashMap::new())),
            address_book: Arc::new(RwLock::new(HashMap::new())),
            reverse_lookup: Arc::new(RwLock::new(HashMap::new())),
            dht_client: Some(dht_client),
        }
    }

    /// Generate a .dark address from ML-DSA public key
    pub fn generate_dark_address(
        public_key: &[u8],
        custom_name: Option<&str>,
    ) -> Result<DarkAddress, DarkResolverError> {
        // Hash the public key with BLAKE3
        let mut hasher = Hasher::new();
        hasher.update(b"dark_address_v1");
        hasher.update(public_key);
        let hash = hasher.finalize();

        // Take first 20 bytes and encode as base58
        let address_bytes = &hash.as_bytes()[..20];
        let address = bs58::encode(address_bytes).into_string();

        // Generate domain name
        let domain = if let Some(name) = custom_name {
            if !Self::is_valid_custom_name(name) {
                return Err(DarkResolverError::InvalidDomain);
            }
            format!("{}.dark", name)
        } else {
            // Use first 8 chars of address as subdomain
            format!("{}.dark", address[..8].to_lowercase())
        };

        Ok(DarkAddress { address, domain })
    }

    /// Validate custom name for .dark domain
    fn is_valid_custom_name(name: &str) -> bool {
        // Must be 3-63 chars, alphanumeric + hyphens, not start/end with hyphen
        name.len() >= 3
            && name.len() <= 63
            && name.chars().all(|c| c.is_alphanumeric() || c == '-')
            && !name.starts_with('-')
            && !name.ends_with('-')
    }

    /// Register a new .dark domain with quantum-resistant signatures.
    ///
    /// Mints a fresh ML-DSA + ML-KEM keypair per call and delegates to
    /// [`Self::register_domain_with_keys`]; only the public keys are
    /// published in the record.
    #[allow(clippy::too_many_arguments)]
    pub fn register_domain<R: CryptoRng + RngCore>(
        &self,
        custom_name: Option<&str>,
        addresses: Vec<NetworkAddress>,
        alias: Option<String>,
        ttl: u32,
        owner_id: PeerId,
        libp2p_peer_id: Vec<u8>,
        rng: &mut R,
    ) -> Result<DarkAddress, DarkResolverError> {
        // Generate ML-DSA keypair for signing
        let signing_keypair = MlDsaKeyPair::generate(rng).map_err(DarkResolverError::MlDsaError)?;

        // Generate ML-KEM keypair for encryption
        let (kem_public, _kem_secret) =
            MlKem768::keygen().map_err(|e| DarkResolverError::CryptoError(e.to_string()))?;

        // Derive the domain from the custom name (or the key-derived address)
        let domain = match custom_name {
            Some(name) => {
                if !Self::is_valid_custom_name(name) {
                    return Err(DarkResolverError::InvalidDomain);
                }
                format!("{}.dark", name)
            }
            None => Self::generate_dark_address(signing_keypair.public_key(), None)?.domain,
        };

        self.register_domain_with_keys(
            &signing_keypair,
            kem_public.as_bytes().to_vec(),
            &domain,
            addresses,
            alias,
            ttl,
            owner_id,
            libp2p_peer_id,
        )
    }

    /// Register a new .dark domain using caller-provided keys.
    ///
    /// Identity-bound registration: the record carries the caller's
    /// persistent ML-DSA signing keypair and ML-KEM public key instead of
    /// freshly minted (and discarded) ones, so the published record is a
    /// proof of possession of the node's long-lived identity.
    #[allow(clippy::too_many_arguments)]
    pub fn register_domain_with_keys(
        &self,
        signing_keypair: &MlDsaKeyPair,
        kem_public: Vec<u8>,
        domain: &str,
        addresses: Vec<NetworkAddress>,
        alias: Option<String>,
        ttl: u32,
        owner_id: PeerId,
        libp2p_peer_id: Vec<u8>,
    ) -> Result<DarkAddress, DarkResolverError> {
        // Validate domain name
        if !Self::is_valid_dark_domain(domain) {
            return Err(DarkResolverError::InvalidDomain);
        }

        // Generate dark address from signing public key (key-derived
        // address bound to the caller-supplied domain)
        let name = domain.strip_suffix(".dark").unwrap_or(domain);
        let dark_address = Self::generate_dark_address(signing_keypair.public_key(), Some(name))?;

        // Create domain record
        let record = DarkDomainRecord::new(
            signing_keypair,
            kem_public,
            addresses,
            alias,
            ttl,
            owner_id,
            libp2p_peer_id,
            dark_address.domain.clone(),
        )?;

        // Store locally
        {
            let mut domains = self
                .domains
                .write()
                .map_err(|_| DarkResolverError::StorageError)?;

            if domains.contains_key(&dark_address.domain) {
                return Err(DarkResolverError::DomainExists);
            }

            domains.insert(dark_address.domain.clone(), record.clone());
        }

        // Update reverse lookup
        {
            let mut reverse = self
                .reverse_lookup
                .write()
                .map_err(|_| DarkResolverError::StorageError)?;
            reverse.insert(dark_address.address.clone(), dark_address.domain.clone());
        }

        // Store in DHT if available
        if let Some(dht) = &self.dht_client {
            let key = Self::domain_to_dht_key(&dark_address.domain);
            let mut value = vec![DARK_DOMAIN_RECORD_PREFIX];
            value.extend_from_slice(
                &bincode::serialize(&record)
                    .map_err(|e| DarkResolverError::DhtError(e.to_string()))?,
            );
            dht.put(&key, &value)?;

            // Write the PeerId index record (one domain per PeerId)
            let index_record = PeerIdIndexRecord::new(
                owner_id,
                dark_address.domain.clone(),
                signing_keypair,
            )?;
            let index_key = Self::peer_id_to_dht_key(&owner_id);
            let mut index_value = vec![PEER_ID_INDEX_RECORD_PREFIX];
            index_value.extend_from_slice(
                &bincode::serialize(&index_record)
                    .map_err(|e| DarkResolverError::DhtError(e.to_string()))?,
            );
            dht.put(&index_key, &index_value)?;

            // Read-after-write: both records must be retrievable through the
            // DHT (remotely) before we report success — a put that never
            // propagated must not print as registered.
            let read_back_domain = read_back_remote(
                dht,
                &key,
                &format!(
                    "domain record not retrievable after publish: {}",
                    dark_address.domain
                ),
            )?;
            // The read-back must be the record we just published: decode it,
            // check the domain binding and the signature.
            let payload = match read_back_domain.first() {
                Some(&DARK_DOMAIN_RECORD_PREFIX) => &read_back_domain[1..],
                _ => read_back_domain.as_slice(),
            };
            let read_back: DarkDomainRecord = bincode::deserialize(payload)
                .map_err(|e| DarkResolverError::DhtError(e.to_string()))?;
            if read_back.domain != dark_address.domain {
                return Err(DarkResolverError::DhtError(format!(
                    "read-back record domain mismatch: expected {}, got {}",
                    dark_address.domain, read_back.domain
                )));
            }
            read_back.verify_signature().map_err(|e| {
                DarkResolverError::DhtError(format!("read-back record signature: {e}"))
            })?;
            // The read-back must be byte-for-byte the record we published (kad
            // stores publisher bytes verbatim), so a stale replica copy signed
            // by a different key cannot satisfy the confirmation.
            if read_back_domain != value {
                return Err(DarkResolverError::DhtError(
                    "read-back record does not match the published record".to_string(),
                ));
            }

            let read_back_index = read_back_remote(
                dht,
                &index_key,
                &format!(
                    "peer-index record not retrievable after publish for owner {:?}",
                    owner_id
                ),
            )?;
            if read_back_index != index_value {
                return Err(DarkResolverError::DhtError(
                    "read-back record does not match the published record".to_string(),
                ));
            }
        }

        Ok(dark_address)
    }

    /// Convert domain to DHT key
    pub fn domain_to_dht_key(domain: &str) -> Vec<u8> {
        let mut hasher = Hasher::new();
        hasher.update(b"dark_domain:");
        hasher.update(domain.as_bytes());
        hasher.finalize().as_bytes().to_vec()
    }

    /// Convert a PeerId to its PeerIdIndexRecord DHT key.
    ///
    /// This is the single derivation of the index key shared by the validator
    /// and the resolver.
    pub fn peer_id_to_dht_key(peer_id: &PeerId) -> Vec<u8> {
        let mut hasher = Hasher::new();
        hasher.update(b"dark_peer_index:");
        hasher.update(
            &bincode::serialize(peer_id)
                .unwrap_or_else(|_| peer_id.as_bytes().to_vec()),
        );
        hasher.finalize().as_bytes().to_vec()
    }

    /// Look up a .dark domain and return its record
    pub fn lookup_domain(&self, domain: &str) -> Result<DarkDomainRecord, DarkResolverError> {
        // Validate domain name
        if !Self::is_valid_dark_domain(domain) {
            return Err(DarkResolverError::InvalidDomain);
        }

        // Try local storage first
        {
            let domains = self
                .domains
                .read()
                .map_err(|_| DarkResolverError::StorageError)?;

            if let Some(record) = domains.get(domain) {
                // The record must carry the requested domain (bound to its DHT key)
                if record.domain != domain {
                    return Err(DarkResolverError::DomainMismatch {
                        expected: domain.to_string(),
                        actual: record.domain.clone(),
                    });
                }
                // Check expiration
                if record.is_expired() {
                    return Err(DarkResolverError::DomainExpired);
                }
                // Verify signature
                record.verify_signature().map_err(|_| DarkResolverError::InvalidSignature)?;
                return Ok(record.clone());
            }
        }

        // Try DHT if not found locally
        if let Some(dht) = &self.dht_client {
            let key = Self::domain_to_dht_key(domain);
            if let Some(value) = dht.get(&key)? {
                // Strip the type-prefix byte before deserialization
                let payload = match value.first() {
                    Some(&DARK_DOMAIN_RECORD_PREFIX) => &value[1..],
                    _ => value.as_slice(),
                };
                let record: DarkDomainRecord = bincode::deserialize(payload)
                    .map_err(|e| DarkResolverError::DhtError(e.to_string()))?;

                // The record must carry the requested domain (bound to its DHT key)
                if record.domain != domain {
                    return Err(DarkResolverError::DomainMismatch {
                        expected: domain.to_string(),
                        actual: record.domain.clone(),
                    });
                }

                // Verify and cache
                if record.is_expired() {
                    return Err(DarkResolverError::DomainExpired);
                }
                record.verify_signature().map_err(|_| DarkResolverError::InvalidSignature)?;

                // Cache locally
                let mut domains = self
                    .domains
                    .write()
                    .map_err(|_| DarkResolverError::StorageError)?;
                domains.insert(domain.to_string(), record.clone());

                return Ok(record);
            }
        }

        Err(DarkResolverError::DomainNotFound)
    }

    /// Resolve a .dark domain to network addresses
    pub fn resolve_addresses(
        &self,
        domain: &str,
    ) -> Result<Vec<NetworkAddress>, DarkResolverError> {
        let record = self.lookup_domain(domain)?;
        Ok(record.addresses)
    }

    /// Add entry to address book
    pub fn add_to_address_book(
        &self,
        name: String,
        dark_address: DarkAddress,
        notes: Option<String>,
    ) -> Result<(), DarkResolverError> {
        let entry = AddressBookEntry {
            name: name.clone(),
            dark_address,
            notes,
            added_at: unix_now_secs(),
        };

        let mut book = self
            .address_book
            .write()
            .map_err(|_| DarkResolverError::StorageError)?;
        book.insert(name, entry);
        Ok(())
    }

    /// Look up address book entry by name
    pub fn lookup_address_book(&self, name: &str) -> Result<AddressBookEntry, DarkResolverError> {
        let book = self
            .address_book
            .read()
            .map_err(|_| DarkResolverError::StorageError)?;
        book.get(name)
            .cloned()
            .ok_or(DarkResolverError::DomainNotFound)
    }

    /// List all address book entries
    pub fn list_address_book(&self) -> Result<Vec<AddressBookEntry>, DarkResolverError> {
        let book = self
            .address_book
            .read()
            .map_err(|_| DarkResolverError::StorageError)?;
        Ok(book.values().cloned().collect())
    }

    /// Update domain record (requires signature from owner)
    pub fn update_domain(
        &self,
        domain: &str,
        record: DarkDomainRecord,
    ) -> Result<(), DarkResolverError> {
        // The record must describe the domain being updated, otherwise a
        // mismatched record would poison the local cache (lookup would then
        // fail with DomainMismatch until restart).
        if record.domain != domain {
            return Err(DarkResolverError::DomainMismatch {
                expected: domain.to_string(),
                actual: record.domain.clone(),
            });
        }

        // Verify the new record's signature
        record.verify_signature()?;

        // Get existing record to verify ownership
        let existing = self.lookup_domain(domain)?;

        // Verify same owner (by comparing signing public keys)
        if existing.signing_public_key != record.signing_public_key {
            return Err(DarkResolverError::InvalidSignature);
        }

        // Update local storage
        {
            let mut domains = self
                .domains
                .write()
                .map_err(|_| DarkResolverError::StorageError)?;
            domains.insert(domain.to_string(), record.clone());
        }

        // Update DHT
        if let Some(dht) = &self.dht_client {
            let key = Self::domain_to_dht_key(domain);
            let mut value = vec![DARK_DOMAIN_RECORD_PREFIX];
            value.extend_from_slice(
                &bincode::serialize(&record)
                    .map_err(|e| DarkResolverError::DhtError(e.to_string()))?,
            );
            dht.put(&key, &value)?;
        }

        Ok(())
    }

    /// Remove expired domains
    pub fn cleanup_expired(&self) -> Result<usize, DarkResolverError> {
        let mut count = 0;
        let mut to_remove = Vec::new();

        // Find expired domains
        {
            let domains = self
                .domains
                .read()
                .map_err(|_| DarkResolverError::StorageError)?;
            for (domain, record) in domains.iter() {
                if record.is_expired() {
                    to_remove.push(domain.clone());
                }
            }
        }

        // Remove expired domains
        {
            let mut domains = self
                .domains
                .write()
                .map_err(|_| DarkResolverError::StorageError)?;
            let mut reverse = self
                .reverse_lookup
                .write()
                .map_err(|_| DarkResolverError::StorageError)?;

            for domain in to_remove {
                if let Some(record) = domains.remove(&domain) {
                    count += 1;
                    // Remove from reverse lookup
                    let addr = Self::generate_dark_address(&record.signing_public_key, None)?;
                    reverse.remove(&addr.address);

                    // Remove from DHT
                    if let Some(dht) = &self.dht_client {
                        let key = Self::domain_to_dht_key(&domain);
                        let _ = dht.remove(&key);
                    }
                }
            }
        }

        Ok(count)
    }

    /// Remove a .dark domain.
    ///
    /// Ownership is enforced: the `signing_keypair` must own the current
    /// record (compared against the record's signing public key) before
    /// removal proceeds. Removal is expressed as an owner-signed tombstone
    /// record (see [`DarkDomainRemovalRecord`]) written to the DHT under the
    /// same key; the local cache is then cleared.
    ///
    /// Limitation: libp2p-kad's `remove_record` is a **local** operation, so
    /// the peer-index record persists on remote replicas until its TTL
    /// expires. A future peer-index TTL republish (or an index tombstone) is
    /// the follow-up; this is documented in `docs/p2p-consolidation-v2.md`.
    pub fn remove_domain(
        &self,
        domain: &str,
        signing_keypair: &MlDsaKeyPair,
    ) -> Result<(), DarkResolverError> {
        // Load the current record (verifies signature + expiry)
        let record = self.lookup_domain(domain)?;

        // Owner-key check: only the record owner may remove it
        if record.signing_public_key != signing_keypair.public_key() {
            return Err(DarkResolverError::InvalidSignature);
        }

        // Express removal as an owner-signed tombstone in the DHT
        if let Some(dht) = &self.dht_client {
            let key = Self::domain_to_dht_key(domain);
            if key.len() != 32 {
                return Err(DarkResolverError::DhtError(format!(
                    "unexpected domain key length: {}",
                    key.len()
                )));
            }
            let mut domain_key = [0u8; 32];
            domain_key.copy_from_slice(&key);

            let tombstone = DarkDomainRemovalRecord::new(
                domain_key,
                signing_keypair,
                unix_now_secs(),
            )?;

            let mut value = vec![TOMBSTONE_RECORD_PREFIX];
            value.extend_from_slice(
                &bincode::serialize(&tombstone)
                    .map_err(|e| DarkResolverError::DhtError(e.to_string()))?,
            );
            dht.put(&key, &value)?;

            // The per-PeerId index record is removed only locally; kad
            // `remove_record` does not propagate, so the index
            // persists on remote replicas until its TTL expires (same
            // limitation as the remove_domain doc comment).
            let peer_key = Self::peer_id_to_dht_key(&record.owner_id);
            dht.remove(&peer_key)?;
        }

        // Remove from local storage
        {
            let mut domains = self
                .domains
                .write()
                .map_err(|_| DarkResolverError::StorageError)?;
            domains.remove(domain);

            // Remove the reverse-lookup entry
            let dark_address = Self::generate_dark_address(&record.signing_public_key, None)?;
            let mut reverse = self
                .reverse_lookup
                .write()
                .map_err(|_| DarkResolverError::StorageError)?;
            reverse.remove(&dark_address.address);
        }

        Ok(())
    }

    /// Classify the local cache entry for `domain` against a candidate
    /// signing key, without consulting the DHT.
    ///
    /// `register_domain_with_keys` reports [`DarkResolverError::DomainExists`]
    /// for any cached entry, including an expired one. Callers must not treat
    /// that as "already registered": a record under the same key is a
    /// re-registration, a record under another key is cryptographically owned
    /// by that key (the record validator rejects a different-key put on every
    /// replica), and an expired record is not a live registration at all —
    /// drop it with [`Self::cleanup_expired`] and republish.
    pub fn existing_registration(
        &self,
        domain: &str,
        signing_public_key: &[u8],
    ) -> Result<ExistingRegistration, DarkResolverError> {
        let domains = self
            .domains
            .read()
            .map_err(|_| DarkResolverError::StorageError)?;
        match domains.get(domain) {
            None => Ok(ExistingRegistration::Absent),
            Some(record) if record.is_expired() => Ok(ExistingRegistration::Expired),
            Some(record) if record.signing_public_key == signing_public_key => {
                Ok(ExistingRegistration::SameKey)
            }
            Some(_) => Ok(ExistingRegistration::OtherKey),
        }
    }
    /// Check whether `signing_public_key` owns the domain's current record.
    pub fn owns_domain(
        &self,
        domain: &str,
        signing_public_key: &[u8],
    ) -> Result<bool, DarkResolverError> {
        let record = self.lookup_domain(domain)?;
        Ok(record.signing_public_key == signing_public_key)
    }

    /// Validates a .dark domain name format
    fn is_valid_dark_domain(domain: &str) -> bool {
        // Must end with .dark
        if !domain.ends_with(".dark") {
            return false;
        }

        // Extract subdomain
        let subdomain = &domain[..domain.len() - 5];

        // Validation rules:
        // - Subdomain length between 3 and 63 chars
        // - Alphanumeric + hyphens
        // - Cannot start or end with hyphen
        // - No consecutive hyphens
        subdomain.len() >= 3
            && subdomain.len() <= 63
            && !subdomain.starts_with('-')
            && !subdomain.ends_with('-')
            && !subdomain.contains("--")
            && subdomain.chars().all(|c| c.is_alphanumeric() || c == '-')
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;

    // Mock DHT client for testing
    struct MockDhtClient {
        storage: Arc<RwLock<HashMap<Vec<u8>, Vec<u8>>>>,
    }

    impl MockDhtClient {
        fn new() -> Self {
            Self {
                storage: Arc::new(RwLock::new(HashMap::new())),
            }
        }
    }

    impl DhtClient for MockDhtClient {
        fn put(&self, key: &[u8], value: &[u8]) -> Result<(), DarkResolverError> {
            let mut storage = self
                .storage
                .write()
                .map_err(|_| DarkResolverError::StorageError)?;
            storage.insert(key.to_vec(), value.to_vec());
            Ok(())
        }

        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, DarkResolverError> {
            let storage = self
                .storage
                .read()
                .map_err(|_| DarkResolverError::StorageError)?;
            Ok(storage.get(key).cloned())
        }

        // Intentionally shares the local path: unit tests do not exercise remote read-back.
        fn get_remote(&self, key: &[u8]) -> Result<Option<Vec<u8>>, DarkResolverError> {
            self.get(key)
        }

        fn remove(&self, key: &[u8]) -> Result<(), DarkResolverError> {
            let mut storage = self
                .storage
                .write()
                .map_err(|_| DarkResolverError::StorageError)?;
            storage.remove(key);
            Ok(())
        }
    }

    #[test]
    fn test_valid_dark_domains() {
        assert!(DarkResolver::is_valid_dark_domain("test.dark"));
        assert!(DarkResolver::is_valid_dark_domain("my-domain.dark"));
        assert!(DarkResolver::is_valid_dark_domain("node123.dark"));
        assert!(DarkResolver::is_valid_dark_domain("a2b.dark"));

        // Invalid cases
        assert!(!DarkResolver::is_valid_dark_domain("invalid"));
        assert!(!DarkResolver::is_valid_dark_domain(".dark"));
        assert!(!DarkResolver::is_valid_dark_domain("test.darknet"));
        assert!(!DarkResolver::is_valid_dark_domain("-test.dark"));
        assert!(!DarkResolver::is_valid_dark_domain("test-.dark"));
        assert!(!DarkResolver::is_valid_dark_domain("test--domain.dark"));
        assert!(!DarkResolver::is_valid_dark_domain("ab.dark")); // too short
        assert!(!DarkResolver::is_valid_dark_domain(&format!(
            "{}.dark",
            "a".repeat(64)
        ))); // too long
    }

    #[test]
    fn test_dark_address_generation() {
        let public_key = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];

        // Generate without custom name
        let addr1 = DarkResolver::generate_dark_address(&public_key, None).unwrap();
        assert!(!addr1.address.is_empty());
        assert!(addr1.domain.ends_with(".dark"));

        // Generate with custom name
        let addr2 = DarkResolver::generate_dark_address(&public_key, Some("mynode")).unwrap();
        assert_eq!(addr2.domain, "mynode.dark");

        // Same public key should generate same address
        let addr3 = DarkResolver::generate_dark_address(&public_key, None).unwrap();
        assert_eq!(addr1.address, addr3.address);
    }

    #[test]
    fn test_domain_registration_and_resolution() {
        let mut rng = thread_rng();
        let resolver = DarkResolver::with_dht(Arc::new(MockDhtClient::new()));
        let owner_id = PeerId::random();
        let addresses = vec![
            NetworkAddress::new([1, 2, 3, 4], 8080),
            NetworkAddress::new([5, 6, 7, 8], 9090),
        ];

        // Register domain
        let dark_addr = resolver
            .register_domain(
                Some("testnode"),
                addresses.clone(),
                Some("Test Node".to_string()),
                3600, // 1 hour TTL
                owner_id,
                vec![],
                &mut rng,
            )
            .unwrap();

        assert_eq!(dark_addr.domain, "testnode.dark");

        // Lookup domain
        let record = resolver.lookup_domain(&dark_addr.domain).unwrap();
        assert_eq!(record.addresses, addresses);
        assert_eq!(record.alias, Some("Test Node".to_string()));
        assert_eq!(record.owner_id, owner_id);
        assert_eq!(record.ttl, 3600);

        // Resolve addresses
        let resolved = resolver.resolve_addresses(&dark_addr.domain).unwrap();
        assert_eq!(resolved, addresses);

        // Try to register same custom name (should fail)
        let result = resolver.register_domain(
            Some("testnode"),
            vec![],
            None,
            3600,
            PeerId::random(),
            vec![],
            &mut rng,
        );
        assert!(matches!(result, Err(DarkResolverError::DomainExists)));
    }

    #[test]
    fn test_address_book() {
        let resolver = DarkResolver::new();
        let dark_addr = DarkAddress {
            address: "3HGvnkH2VwR3cD8r7shs7V".to_string(),
            domain: "mynode.dark".to_string(),
        };

        // Add to address book
        resolver
            .add_to_address_book(
                "Alice's Node".to_string(),
                dark_addr.clone(),
                Some("Primary node".to_string()),
            )
            .unwrap();

        // Lookup by name
        let entry = resolver.lookup_address_book("Alice's Node").unwrap();
        assert_eq!(entry.dark_address, dark_addr);
        assert_eq!(entry.notes, Some("Primary node".to_string()));

        // List all entries
        let entries = resolver.list_address_book().unwrap();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn test_domain_expiration() {
        let mut rng = thread_rng();
        let resolver = DarkResolver::new();
        let owner_id = PeerId::random();

        // Create an already expired record
        let signing_keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
        let (kem_public, _) = MlKem768::keygen().unwrap();

        let mut record = DarkDomainRecord {
            domain: "expired.dark".to_string(),
            signing_public_key: signing_keypair.public_key().to_vec(),
            encryption_public_key: kem_public.as_bytes().to_vec(),
            addresses: vec![NetworkAddress::new([1, 2, 3, 4], 8080)],
            alias: None,
            ttl: 60,
            registered_at: 1000,
            expires_at: 1060, // Already expired
            owner_id,
            libp2p_peer_id: vec![],
            signature: vec![],
            metadata: HashMap::new(),
        };

        // Sign the record
        record.sign(&signing_keypair).unwrap();

        // Manually insert expired record
        {
            let mut domains = resolver.domains.write().unwrap();
            domains.insert("expired.dark".to_string(), record);
        }

        // Try to lookup - should fail with DomainExpired
        let result = resolver.lookup_domain("expired.dark");
        assert!(matches!(result, Err(DarkResolverError::DomainExpired)));

        // Cleanup should remove it
        let removed = resolver.cleanup_expired().unwrap();
        assert_eq!(removed, 1);

        // Should now be not found
        let result = resolver.lookup_domain("expired.dark");
        assert!(matches!(result, Err(DarkResolverError::DomainNotFound)));
    }

    #[test]
    fn test_existing_registration_classification() {
        let mut rng = thread_rng();
        let resolver = DarkResolver::new();
        let signing_keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
        let other_keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
        let (kem_public, _) = MlKem768::keygen().unwrap();
        let key = signing_keypair.public_key().to_vec();

        // Absent: nothing cached for this domain.
        assert_eq!(
            resolver.existing_registration("alice.dark", &key).unwrap(),
            ExistingRegistration::Absent
        );

        // Same key: this is a re-registration.
        resolver
            .register_domain_with_keys(
                &signing_keypair,
                kem_public.as_bytes().to_vec(),
                "alice.dark",
                vec![NetworkAddress::new([1, 2, 3, 4], 8080)],
                None,
                3600,
                PeerId::random(),
                vec![0x00, 0x2a, 7, 8, 9],
            )
            .unwrap();
        assert_eq!(
            resolver.existing_registration("alice.dark", &key).unwrap(),
            ExistingRegistration::SameKey
        );

        // Different key: the record is owned by that key.
        assert_eq!(
            resolver
                .existing_registration("alice.dark", other_keypair.public_key())
                .unwrap(),
            ExistingRegistration::OtherKey
        );
    }

    #[test]
    fn test_existing_registration_reports_expired_as_republishable() {
        let mut rng = thread_rng();
        let resolver = DarkResolver::new();
        let signing_keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
        let (kem_public, _) = MlKem768::keygen().unwrap();
        let mut record = DarkDomainRecord {
            domain: "stale.dark".to_string(),
            signing_public_key: signing_keypair.public_key().to_vec(),
            encryption_public_key: kem_public.as_bytes().to_vec(),
            addresses: vec![NetworkAddress::new([1, 2, 3, 4], 8080)],
            alias: None,
            ttl: 60,
            registered_at: 1000,
            expires_at: 1060, // long expired
            owner_id: PeerId::random(),
            libp2p_peer_id: vec![],
            signature: vec![],
            metadata: HashMap::new(),
        };
        record.sign(&signing_keypair).unwrap();
        {
            let mut domains = resolver.domains.write().unwrap();
            domains.insert("stale.dark".to_string(), record);
        }

        // An expired entry is not a live registration: report Expired even for
        // the owning key, so the caller republishes instead of reporting
        // "already registered".
        assert_eq!(
            resolver
                .existing_registration("stale.dark", signing_keypair.public_key())
                .unwrap(),
            ExistingRegistration::Expired
        );
        // Dropping it makes the next publish a fresh one.
        assert_eq!(resolver.cleanup_expired().unwrap(), 1);
        assert_eq!(
            resolver
                .existing_registration("stale.dark", signing_keypair.public_key())
                .unwrap(),
            ExistingRegistration::Absent
        );
    }

    #[test]
    fn test_signature_verification() {
        let mut rng = thread_rng();
        let signing_keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
        let (kem_public, _) = MlKem768::keygen().unwrap();
        let owner_id = PeerId::random();

        // Create and sign a record
        let record = DarkDomainRecord::new(
            &signing_keypair,
            kem_public.as_bytes().to_vec(),
            vec![NetworkAddress::new([1, 2, 3, 4], 8080)],
            None,
            3600,
            owner_id,
            vec![],
            "signature-test.dark".to_string(),
        )
        .unwrap();

        // Verify signature should succeed
        assert!(record.verify_signature().is_ok());

        // Tamper with the record
        let mut tampered = record.clone();
        tampered.ttl = 7200; // Change TTL

        // Verification should fail
        assert!(tampered.verify_signature().is_err());
    }
}
