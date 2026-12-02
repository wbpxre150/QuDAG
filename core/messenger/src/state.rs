//! Node-side messenger orchestration: identity-bound `.dark` registration,
//! signature-verified DHT resolution, and registration status/revocation.
//!
//! [`MessengerState`] ties the node's persistent identity to the P2P DHT:
//! `register_dark` publishes the identity's ML-DSA/ML-KEM public keys under
//! its `.dark` address, and `resolve` fetches another node's record and
//! enforces its ML-DSA signature before the keys are trusted.

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use libp2p::{Multiaddr, PeerId};
use serde::{Deserialize, Serialize};

use qudag_network::dark_resolver::{DarkAddress, DarkResolver};
use qudag_network::{NetworkAddress, P2PDhtAdapter, P2PHandle, PeerId as NetworkPeerId};

use crate::contacts::ContactStore;
use crate::identity::IdentityStore;
use crate::message::MessageStore;
use crate::{MessengerError, Result};

/// Default TTL for identity-bound dark registrations (seconds, 24 h).
const DARK_TTL_SECS: u32 = 86_400;

/// A dark domain record resolved from the DHT with its ML-DSA signature
/// verified (the record is a proof of possession of both public keys).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResolvedRecord {
    /// The resolved domain (e.g. "alice.dark").
    pub domain: String,
    /// The owner's libp2p PeerId bytes (multihash); circuits exit at it.
    pub app_peer_id: Vec<u8>,
    /// The owner's network addresses.
    pub addresses: Vec<NetworkAddress>,
    /// The owner's ML-DSA public key bytes (1952).
    pub signing_public_key: Vec<u8>,
    /// The owner's ML-KEM public key bytes (1184).
    pub kem_public_key: Vec<u8>,
    /// The record's TTL in seconds.
    pub ttl: u32,
    /// The record's expiration timestamp (epoch seconds).
    pub expires_at: u64,
}

/// The node's own dark registration status.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DarkStatus {
    /// The identity's dark address domain (e.g. "alice.dark").
    pub domain: String,
    /// Whether the domain currently resolves (local cache or DHT).
    pub registered: bool,
    /// Expiration of the current record, if registered.
    pub expires_at: Option<u64>,
    /// Addresses of the current record, if registered.
    pub addresses: Vec<NetworkAddress>,
}

/// Messenger orchestration state for a running node.
pub struct MessengerState {
    /// The node's persistent identity, created by `messenger identity
    /// --name <n>` (absent until then).
    identity: Mutex<Option<Arc<IdentityStore>>>,
    /// The contacts store.
    contacts: Arc<ContactStore>,
    /// The message (inbox/outbox) store.
    messages: Arc<MessageStore>,
    /// The node's P2P handle.
    p2p: Arc<P2PHandle>,
    /// The dark domain resolver backed by the P2P DHT.
    resolver: Arc<DarkResolver>,
}

impl MessengerState {
    /// Build the messenger state for a running node.
    ///
    /// Loads the persisted identity if one exists; it is created on first
    /// `messenger identity --name <n>`, not here.
    pub async fn new(p2p_handle: Arc<P2PHandle>, data_dir: &Path) -> Result<Self> {
        let resolver = Arc::new(DarkResolver::with_dht(Arc::new(P2PDhtAdapter::new(
            p2p_handle.clone(),
        ))));
        let identity = IdentityStore::load(data_dir)?.map(Arc::new);
        let contacts = Arc::new(ContactStore::new(data_dir).await?);
        let messages = Arc::new(MessageStore::new(data_dir).await?);

        Ok(Self {
            identity: Mutex::new(identity),
            contacts,
            messages,
            p2p: p2p_handle,
            resolver,
        })
    }

    /// The node's identity, if one has been created.
    pub fn identity(&self) -> Option<Arc<IdentityStore>> {
        self.lock_identity().clone()
    }

    /// The node's P2P handle.
    pub fn p2p(&self) -> &Arc<P2PHandle> {
        &self.p2p
    }

    /// The dark domain resolver.
    pub fn resolver(&self) -> &Arc<DarkResolver> {
        &self.resolver
    }

    /// The contacts store.
    pub fn contacts(&self) -> &Arc<ContactStore> {
        &self.contacts
    }

    /// The message (inbox/outbox) store.
    pub fn messages(&self) -> &Arc<MessageStore> {
        &self.messages
    }

    /// Register the node's identity under its dark address in the DHT.
    ///
    /// The published record carries the identity's persistent ML-DSA
    /// signing key and ML-KEM public key, signed by that keypair, plus the
    /// node's live libp2p PeerId and listener addresses.
    pub async fn register_dark(&self) -> Result<DarkAddress> {
        let identity = self
            .identity
            .lock()
            .expect("identity mutex poisoned")
            .clone()
            .ok_or(MessengerError::NoIdentity)?;

        let addresses = self.listen_addresses().await;
        let local_peer_id = self.p2p.local_peer_id().await;

        self.resolver
            .register_domain_with_keys(
                identity.signing_keypair(),
                identity.identity().kem_public_key.clone(),
                identity.dark_address(),
                addresses,
                None,
                DARK_TTL_SECS,
                Self::network_peer_id(&local_peer_id),
                local_peer_id.to_bytes(),
            )
            .map_err(MessengerError::Dark)
    }

    /// Resolve a dark domain through the DHT, enforcing the record's
    /// ML-DSA signature before any of its keys are trusted.
    pub async fn resolve(&self, domain: &str) -> Result<ResolvedRecord> {
        let record = self.resolver.lookup_domain(domain).map_err(MessengerError::Dark)?;
        Ok(ResolvedRecord {
            domain: record.domain,
            app_peer_id: record.libp2p_peer_id,
            addresses: record.addresses,
            signing_public_key: record.signing_public_key,
            kem_public_key: record.encryption_public_key,
            ttl: record.ttl,
            expires_at: record.expires_at,
        })
    }

    /// Check whether a dark domain resolves to a signature-verified record.
    pub async fn dark_check(&self, domain: &str) -> bool {
        self.resolver.lookup_domain(domain).is_ok()
    }

    /// The node's own dark registration status, if an identity exists.
    pub async fn dark_status(&self) -> Option<DarkStatus> {
        let identity = self.identity()?;
        let record = self
            .resolver
            .lookup_domain(identity.dark_address())
            .ok();
        Some(DarkStatus {
            domain: identity.dark_address().to_string(),
            registered: record.is_some(),
            expires_at: record.as_ref().map(|r| r.expires_at),
            addresses: record.map(|r| r.addresses).unwrap_or_default(),
        })
    }

    /// Revoke the node's own dark registration (owner-signed DHT tombstone
    /// plus local cache delete).
    pub async fn dark_revoke(&self) -> Result<()> {
        let identity = self
            .identity
            .lock()
            .expect("identity mutex poisoned")
            .clone()
            .ok_or(MessengerError::NoIdentity)?;
        self.resolver
            .remove_domain(identity.dark_address(), identity.signing_keypair())
            .map_err(MessengerError::Dark)
    }

    /// Lock the identity field (clones the inner `Arc` out by the caller).
    fn lock_identity(&self) -> std::sync::MutexGuard<'_, Option<Arc<IdentityStore>>> {
        self.identity.lock().expect("identity mutex poisoned")
    }

    /// Convert the node's listener multiaddrs to network addresses;
    /// listeners without an IP + TCP port (unix, quic, memory, …) are
    /// skipped.
    async fn listen_addresses(&self) -> Vec<NetworkAddress> {
        self.p2p
            .listeners()
            .await
            .into_iter()
            .filter_map(|ma| multiaddr_to_network_address(&ma))
            .collect()
    }

    /// Derive the 32-byte network [`NetworkPeerId`] from a libp2p PeerId
    /// (same derivation as `qudag_network`'s connection manager: first 32
    /// multihash bytes, zero-padded).
    fn network_peer_id(peer_id: &PeerId) -> NetworkPeerId {
        let peer_bytes = peer_id.to_bytes();
        let mut bytes_array = [0u8; 32];
        let len = peer_bytes.len().min(32);
        bytes_array[..len].copy_from_slice(&peer_bytes[..len]);
        NetworkPeerId::from_bytes(bytes_array)
    }
}

/// Derive a [`NetworkAddress`] from a `/ip4|ip6/.../tcp/...` multiaddr;
/// `None` for anything without an IP and a TCP port.
fn multiaddr_to_network_address(multiaddr: &Multiaddr) -> Option<NetworkAddress> {
    let mut ip = None;
    let mut port = None;
    for protocol in multiaddr.iter() {
        match protocol {
            libp2p::multiaddr::Protocol::Ip4(addr) => ip = Some(IpAddr::V4(addr)),
            libp2p::multiaddr::Protocol::Ip6(addr) => ip = Some(IpAddr::V6(addr)),
            libp2p::multiaddr::Protocol::Tcp(p) => port = Some(p),
            _ => {}
        }
    }
    match (ip, port) {
        (Some(ip), Some(port)) => Some(NetworkAddress::from_ip_port(ip, port)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::RwLock;

    use qudag_crypto::ml_dsa::MlDsaKeyPair;
    use qudag_crypto::ml_kem::MlKem768;
    use qudag_network::dark_resolver::{DarkDomainRecord, DarkResolverError, DhtClient};
    use rand::thread_rng;

    /// In-memory DHT standing in for the swarm so registration and
    /// resolution can be exercised without a live P2P node.
    struct MemoryDht {
        storage: RwLock<HashMap<Vec<u8>, Vec<u8>>>,
    }

    impl MemoryDht {
        fn new() -> Self {
            Self {
                storage: RwLock::new(HashMap::new()),
            }
        }
    }

    impl DhtClient for MemoryDht {
        fn put(&self, key: &[u8], value: &[u8]) -> std::result::Result<(), DarkResolverError> {
            self.storage
                .write()
                .unwrap()
                .insert(key.to_vec(), value.to_vec());
            Ok(())
        }

        fn get(&self, key: &[u8]) -> std::result::Result<Option<Vec<u8>>, DarkResolverError> {
            Ok(self.storage.read().unwrap().get(key).cloned())
        }

        // Shares the local path: these unit tests do not exercise the
        // remote-only read-back semantics.
        fn get_remote(&self, key: &[u8]) -> std::result::Result<Option<Vec<u8>>, DarkResolverError> {
            self.get(key)
        }

        fn remove(&self, key: &[u8]) -> std::result::Result<(), DarkResolverError> {
            self.storage.write().unwrap().remove(key);
            Ok(())
        }
    }

    #[test]
    fn register_domain_with_keys_is_identity_bound() {
        let resolver = DarkResolver::with_dht(Arc::new(MemoryDht::new()));

        let mut rng = thread_rng();
        let keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
        let (kem_public, _kem_secret) = MlKem768::keygen().unwrap();
        let owner = NetworkPeerId::random();
        let libp2p_peer_id = vec![0x00, 0x2a, 7, 8, 9];
        let addresses = vec![NetworkAddress::new([127, 0, 0, 1], 4141)];

        let dark = resolver
            .register_domain_with_keys(
                &keypair,
                kem_public.as_bytes().to_vec(),
                "identitybound.dark",
                addresses.clone(),
                None,
                3600,
                owner,
                libp2p_peer_id.clone(),
            )
            .unwrap();

        assert_eq!(dark.domain, "identitybound.dark");

        let record = resolver.lookup_domain("identitybound.dark").unwrap();
        // The record carries the caller's persistent keys, not fresh ones.
        assert_eq!(record.signing_public_key, keypair.public_key().to_vec());
        assert_eq!(
            record.encryption_public_key,
            kem_public.as_bytes().to_vec()
        );
        assert_eq!(record.libp2p_peer_id, libp2p_peer_id);
        assert_eq!(record.owner_id, owner);
        assert_eq!(record.addresses, addresses);
        // And the signature verifies against the caller's public key.
        record.verify_signature().unwrap();
    }

    #[test]
    fn resolve_rejects_tampered_signature() {
        let dht = Arc::new(MemoryDht::new());
        let dht_dyn: Arc<dyn DhtClient> = dht.clone();
        let publisher = DarkResolver::with_dht(Arc::clone(&dht_dyn));

        let mut rng = thread_rng();
        let keypair = MlDsaKeyPair::generate(&mut rng).unwrap();
        let (kem_public, _kem_secret) = MlKem768::keygen().unwrap();

        publisher
            .register_domain_with_keys(
                &keypair,
                kem_public.as_bytes().to_vec(),
                "tampered.dark",
                vec![NetworkAddress::new([127, 0, 0, 1], 4141)],
                None,
                3600,
                NetworkPeerId::random(),
                vec![0x00, 0x2a, 7, 8, 9],
            )
            .unwrap();

        // Corrupt the signature of the DHT-stored record.
        let key = DarkResolver::domain_to_dht_key("tampered.dark");
        let value = dht.storage.read().unwrap().get(&key).cloned().unwrap();
        let payload = &value[1..]; // strip DARK_DOMAIN_RECORD_PREFIX
        let mut record: DarkDomainRecord = bincode::deserialize(payload).unwrap();
        *record.signature.last_mut().unwrap() ^= 0x01;
        let mut new_value = vec![qudag_network::dht_validation::DARK_DOMAIN_RECORD_PREFIX];
        new_value.extend_from_slice(&bincode::serialize(&record).unwrap());
        dht.storage.write().unwrap().insert(key, new_value);

        // A fresh resolver (empty local cache) must reject the tampered
        // record fetched from the DHT.
        let resolver = DarkResolver::with_dht(Arc::clone(&dht_dyn));
        let err = resolver.lookup_domain("tampered.dark").unwrap_err();
        assert!(matches!(err, DarkResolverError::InvalidSignature));
    }
}
