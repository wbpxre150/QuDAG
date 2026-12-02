//! Node-side messenger orchestration: identity-bound `.dark` registration,
//! signature-verified DHT resolution, and registration status/revocation.
//!
//! [`MessengerState`] ties the node's persistent identity to the P2P DHT:
//! `register_dark` publishes the identity's ML-DSA/ML-KEM public keys under
//! its `.dark` address, and `resolve` fetches another node's record and
//! enforces its ML-DSA signature before the keys are trusted.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::str::FromStr;

use libp2p::{Multiaddr, PeerId};
use qudag_crypto::kem::PublicKey as KemPublicKey;
use qudag_crypto::MlDsaPublicKey;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use qudag_network::dark_resolver::{
    DarkAddress, DarkResolver, DarkResolverError, ExistingRegistration,
};
use qudag_network::onion::cells::MAX_MESSAGE_SIZE;
use qudag_network::{
    is_relay_peerid, NetworkAddress, P2PDhtAdapter, P2PHandle, PeerId as NetworkPeerId,
};

use crate::contacts::{Contact, ContactStore};
use crate::crypto::{EncryptedEnvelope, MessengerCrypto};
use crate::identity::IdentityStore;
use crate::message::{Message, MessageStore};
use crate::rpc::{
    key_fingerprint, DhtMetrics, DarkCheckResult, IdentityInfo, InboxEntry, MessengerRpc,
    MessengerRpcError, MessengerStatus, ReadResult, SendResult,
};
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
    /// Whether the most recent `dark register` found the domain already
    /// registered under this identity (in-process re-registration).
    #[serde(default)]
    pub already: bool,
}

/// DHT and circuit counters tracked by the messenger (surfaced by
/// `messenger_dht_metrics` and `messenger_status`).
#[derive(Debug, Default)]
struct DhtCounters {
    /// Dark domains this node has registered.
    domains_registered: u64,
    /// Domain of the last resolve.
    last_resolve_domain: Option<String>,
    /// Whether the last resolve found a signature-verified record.
    last_resolve_found: Option<bool>,
    /// Onion circuits built by the messenger.
    circuits_built: u64,
}

/// Bounded capacity of the inbound delivery queue
/// ([`MessengerState::spawn_incoming_worker`]).
pub const INCOMING_CHANNEL_CAPACITY: usize = 256;

/// Maximum number of inbound messages processed concurrently by the delivery
/// worker ([`MessengerState::spawn_incoming_worker`]).
///
/// Bounds the per-message work (each unknown sender costs a DHT lookup)
/// without serializing the queue, so one slow lookup cannot hold up the
/// messages behind it.
pub const INCOMING_CONCURRENCY: usize = 4;

/// Callback recording a resolve outcome (`domain`, `found`).
///
/// [`Inbox::handle_incoming`] performs an unknown-sender DHT lookup; the
/// observer lets the node count that lookup in its DHT metrics without
/// coupling the network-free [`Inbox`] to [`MessengerState`].
pub type ResolveObserver = Arc<dyn Fn(&str, bool) + Send + Sync>;

/// Pure crypto/store core for message composition and delivery: identity,
/// contacts, and the inbox/outbox store, plus an optional DHT resolver for
/// unknown-sender lookups.
///
/// This is the network-free seam: [`Inbox::new`] builds one without a P2P
/// handle or resolver (sender verification then relies on stored contacts),
/// while production [`MessengerState`] carries the node's resolver via
/// [`Inbox::with_resolver`].
pub struct Inbox {
    /// The node's persistent identity, created by `messenger identity
    /// --name <n>` (absent until then).
    identity: Mutex<Option<Arc<IdentityStore>>>,
    /// The contacts store.
    contacts: Arc<ContactStore>,
    /// The message (inbox/outbox) store.
    messages: Arc<MessageStore>,
    /// Optional DHT resolver for unknown-sender lookups (`None` in the
    /// network-free test seam).
    resolver: Option<Arc<DarkResolver>>,
    /// Records inbound unknown-sender lookups in the node's DHT metrics
    /// (`None` in the network-free test seam).
    resolve_observer: Option<ResolveObserver>,
}

impl Inbox {
    /// Inbox-only constructor: no P2P handle, no DHT resolver.
    pub fn new(
        identity: Option<Arc<IdentityStore>>,
        contacts: Arc<ContactStore>,
        messages: Arc<MessageStore>,
    ) -> Self {
        Self {
            identity: Mutex::new(identity),
            contacts,
            messages,
            resolver: None,
            resolve_observer: None,
        }
    }

    /// Production constructor with the node's DHT resolver and the observer
    /// that records inbound sender lookups.
    pub fn with_resolver(
        identity: Option<Arc<IdentityStore>>,
        contacts: Arc<ContactStore>,
        messages: Arc<MessageStore>,
        resolver: Arc<DarkResolver>,
        resolve_observer: Option<ResolveObserver>,
    ) -> Self {
        Self {
            identity: Mutex::new(identity),
            contacts,
            messages,
            resolver: Some(resolver),
            resolve_observer,
        }
    }

    /// The identity, if one has been created.
    pub fn identity(&self) -> Option<Arc<IdentityStore>> {
        self.identity
            .lock()
            .expect("identity mutex poisoned")
            .clone()
    }

    /// Store the identity (set by `messenger identity --name <n>`).
    pub fn set_identity(&self, identity: Arc<IdentityStore>) {
        *self.identity.lock().expect("identity mutex poisoned") = Some(identity);
    }

    /// The contacts store.
    pub fn contacts(&self) -> &Arc<ContactStore> {
        &self.contacts
    }

    /// The message (inbox/outbox) store.
    pub fn messages(&self) -> &Arc<MessageStore> {
        &self.messages
    }

    /// Build an encrypted, signed outbound message for `address` (no send).
    ///
    /// Recipient keys come from the contact store, else the DHT-resolved
    /// record (requires the resolver). The ML-DSA signature covers the
    /// canonical tuple `from_address ‖ to_address ‖ id ‖ timestamp ‖ content`.
    pub async fn build_outbound_message(
        &self,
        address: &str,
        text: &str,
    ) -> std::result::Result<Message, MessengerRpcError> {
        let kem_pk = match self.contacts.get(address).await {
            Some(contact) => contact.get_kem_key().map_err(MessengerRpcError::Domain)?,
            None => {
                let resolver = self
                    .resolver
                    .as_ref()
                    .ok_or_else(|| {
                        MessengerRpcError::P2P(
                            "no DHT resolver available for unknown address".to_string(),
                        )
                    })?;
                let record = resolver
                    .lookup_domain(address)
                    .map_err(|e| MessengerRpcError::Domain(MessengerError::Dark(e)))?;
                KemPublicKey::from_bytes(&record.encryption_public_key).map_err(|e| {
                    MessengerRpcError::Domain(MessengerError::Crypto(format!(
                        "invalid record KEM key: {e}"
                    )))
                })?
            }
        };
        self.build_outbound_message_with(address, text, kem_pk).await
    }

    /// Build the outbound message against an already-resolved recipient KEM
    /// public key (used by [`MessengerState::send_message`], which resolves
    /// the keys once for both the circuit and the message).
    async fn build_outbound_message_with(
        &self,
        address: &str,
        text: &str,
        recipient_kem_pk: KemPublicKey,
    ) -> std::result::Result<Message, MessengerRpcError> {
        let identity = self
            .identity()
            .ok_or(MessengerRpcError::Domain(MessengerError::NoIdentity))?;
        let envelope = MessengerCrypto::encrypt(&recipient_kem_pk, text.as_bytes())?;
        let content = bincode::serialize(&envelope)
            .map_err(|e| MessengerRpcError::Domain(MessengerError::Bincode(e)))?;
        let mut message = Message::new(
            identity.dark_address().to_string(),
            address.to_string(),
            content,
            vec![],
        );
        message.signature =
            MessengerCrypto::sign(identity.signing_keypair(), &message.signing_input())?;
        Ok(message)
    }

    /// Process an onion payload delivered at the exit hop: verify the
    /// sender's signature (contact key, else the DHT-resolved record key),
    /// persist the encrypted message, and stamp the contact's last_seen.
    /// Returns the message id; rejects on bad signature or wrong recipient.
    pub async fn handle_incoming(&self, _peer_id: PeerId, payload: &[u8]) -> Result<String> {
        // Explicit size guard before deserialization: do not rely on
        // serde's implicit preallocation bound.
        if payload.len() > MAX_MESSAGE_SIZE {
            return Err(MessengerError::PayloadTooLarge {
                size: payload.len(),
                limit: MAX_MESSAGE_SIZE,
            });
        }
        let identity = self.identity().ok_or(MessengerError::NoIdentity)?;
        let message: Message = bincode::deserialize(payload)?;

        let verified = match self.contacts.get(&message.from_address).await {
            Some(contact) => {
                let pk = contact.get_signing_key()?;
                MessengerCrypto::verify(&pk, &message.signing_input(), &message.signature)?
            }
            None => {
                let resolver = self
                    .resolver
                    .as_ref()
                    .ok_or_else(|| {
                        MessengerError::Crypto(
                            "no DHT resolver available for unknown sender".to_string(),
                        )
                    })?;
                let lookup = resolver.lookup_domain(&message.from_address);
                // The only DHT read on the receive path: report it so
                // `messenger dht-metrics` reflects inbound lookups too.
                if let Some(observer) = &self.resolve_observer {
                    observer(&message.from_address, lookup.is_ok());
                }
                let record = lookup.map_err(MessengerError::Dark)?;
                let pk = MlDsaPublicKey::from_bytes(&record.signing_public_key)
                    .map_err(|e| MessengerError::Crypto(format!("invalid record signing key: {e}")))?;
                MessengerCrypto::verify(&pk, &message.signing_input(), &message.signature)?
            }
        };
        if !verified {
            return Err(MessengerError::Crypto(format!(
                "signature verification failed for message {} from {}",
                message.id, message.from_address
            )));
        }

        // Only accept messages addressed to this identity.
        if message.to_address != identity.dark_address() {
            return Err(MessengerError::Crypto(format!(
                "message {} is not addressed to {} (to {})",
                message.id, identity.dark_address(), message.to_address
            )));
        }

        self.messages.add_inbox(message.clone()).await?;
        // Stamp the sender contact's last_seen (unknown senders are ignored).
        let _ = self.contacts.update_last_seen(&message.from_address).await;
        Ok(message.id)
    }

    /// Read and decrypt the 1-based inbox entry; marks it read.
    pub async fn read_message(
        &self,
        index: usize,
    ) -> std::result::Result<ReadResult, MessengerRpcError> {
        let identity = self
            .identity()
            .ok_or(MessengerRpcError::Domain(MessengerError::NoIdentity))?;
        let message = self
            .messages
            .get_inbox(index)
            .await
            .ok_or(MessengerRpcError::Domain(MessengerError::MessageNotFound(index)))?;
        let envelope: EncryptedEnvelope = bincode::deserialize(&message.content)
            .map_err(|e| MessengerRpcError::Domain(MessengerError::Bincode(e)))?;
        let plaintext = MessengerCrypto::decrypt(&envelope, identity.kem_secret_key())?;
        self.messages.mark_read(index).await?;
        Ok(ReadResult {
            id: message.id,
            from_address: message.from_address,
            timestamp: message.timestamp,
            plaintext: String::from_utf8_lossy(&plaintext).into_owned(),
        })
    }
}

/// Messenger orchestration state for a running node.
pub struct MessengerState {
    /// The inbox/outbox core (identity, contacts, messages, resolver).
    inbox: Inbox,
    /// The node's P2P handle.
    p2p: Arc<P2PHandle>,
    /// The dark domain resolver backed by the P2P DHT.
    resolver: Arc<DarkResolver>,
    /// The node's data directory (identity creation).
    data_dir: PathBuf,
    /// DHT/circuit counters.
    dht_counters: Arc<Mutex<DhtCounters>>,
    /// Inbound messages dropped because the delivery queue was full.
    dropped_incoming: AtomicU64,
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
        let dht_counters = Arc::new(Mutex::new(DhtCounters::default()));
        // Inbound sender lookups are recorded through the same counters, so
        // `messenger dht-metrics` covers both directions.
        let counters = Arc::clone(&dht_counters);
        let resolve_observer: Option<ResolveObserver> = Some(Arc::new(
            move |domain: &str, found: bool| Self::record_resolve_in(&counters, domain, found),
        ));
        let inbox = Inbox::with_resolver(
            identity,
            contacts,
            messages,
            Arc::clone(&resolver),
            resolve_observer,
        );

        Ok(Self {
            inbox,
            p2p: p2p_handle,
            resolver,
            data_dir: data_dir.to_path_buf(),
            dht_counters,
            dropped_incoming: AtomicU64::new(0),
        })
    }

    /// The node's identity, if one has been created.
    pub fn identity(&self) -> Option<Arc<IdentityStore>> {
        self.inbox.identity()
    }

    /// Replace the in-memory identity (persisted-identity rotation; also
    /// used by tests exercising identity replacement).
    pub fn set_identity(&self, identity: Arc<IdentityStore>) {
        self.inbox.set_identity(identity);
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
        self.inbox.contacts()
    }

    /// The message (inbox/outbox) store.
    pub fn messages(&self) -> &Arc<MessageStore> {
        self.inbox.messages()
    }

    /// Register the node's identity under its dark address in the DHT.
    ///
    /// The published record carries the identity's persistent ML-DSA
    /// signing key and ML-KEM public key, signed by that keypair, plus the
    /// node's live libp2p PeerId and listener addresses.
    ///
    /// Idempotent in-process: when the domain is already registered under
    /// this identity's signing key, the existing registration is returned
    /// with `already = true` (no re-publish). A domain registered under a
    /// different signing key is an error
    /// ([`MessengerError::DomainKeyMismatch`]) — the record is
    /// cryptographically owned by that key, and the DHT record validator
    /// rejects different-key rebinding on every replica.
    ///
    /// An expired local record is not a live registration: it is dropped and
    /// the record is published again (see
    /// [`DarkResolver::existing_registration`]).
    ///
    /// Returns the dark address and whether it was already registered.
    pub async fn register_dark(&self) -> Result<(DarkAddress, bool)> {
        let identity = self.inbox.identity().ok_or(MessengerError::NoIdentity)?;
        let domain = identity.dark_address().to_string();
        let identity_key = identity.signing_keypair().public_key().to_vec();

        // At most two attempts: the second follows dropping an expired local
        // record, which is not a live registration.
        for _attempt in 0..2 {
            match self.publish_dark(identity.as_ref()).await {
                Ok(dark) => {
                    self.dht_counters
                        .lock()
                        .expect("dht counters poisoned")
                        .domains_registered += 1;
                    return Ok((dark, false));
                }
                Err(DarkResolverError::DomainExists) => {
                    match self
                        .resolver
                        .existing_registration(&domain, &identity_key)
                        .map_err(MessengerError::Dark)?
                    {
                        // Same identity: the domain is already registered;
                        // derive the dark address exactly as
                        // register_domain_with_keys did.
                        ExistingRegistration::SameKey => {
                            let name = domain.strip_suffix(".dark").unwrap_or(&domain);
                            let dark = DarkResolver::generate_dark_address(&identity_key, Some(name))
                                .map_err(MessengerError::Dark)?;
                            return Ok((dark, true));
                        }
                        // Different identity: the record is cryptographically
                        // owned by that key, and the DHT record validator
                        // rejects a different-key put on every replica.
                        ExistingRegistration::OtherKey => {
                            return Err(MessengerError::DomainKeyMismatch { domain });
                        }
                        // Expired local record: drop it and publish again.
                        ExistingRegistration::Expired => {
                            self.resolver
                                .cleanup_expired()
                                .map_err(MessengerError::Dark)?;
                        }
                        // Raced with a cleanup: retry the publish.
                        ExistingRegistration::Absent => {}
                    }
                }
                Err(e) => return Err(MessengerError::Dark(e)),
            }
        }

        // The expired entry survived `cleanup_expired` (a concurrent lookup
        // repopulated it): report the expiry rather than claiming success.
        Err(MessengerError::Dark(DarkResolverError::DomainExpired))
    }

    /// Publish the identity's `.dark` record (local cache + DHT, with the
    /// remote read-back check).
    async fn publish_dark(
        &self,
        identity: &IdentityStore,
    ) -> std::result::Result<DarkAddress, DarkResolverError> {
        let addresses = self.listen_addresses().await;
        let local_peer_id = self.p2p.local_peer_id().await;
        self.resolver.register_domain_with_keys(
            identity.signing_keypair(),
            identity.identity().kem_public_key.clone(),
            identity.dark_address(),
            addresses,
            None,
            DARK_TTL_SECS,
            Self::network_peer_id(&local_peer_id),
            local_peer_id.to_bytes(),
        )
    }

    /// Resolve a dark domain through the DHT, enforcing the record's
    /// ML-DSA signature before any of its keys are trusted.
    pub async fn resolve(&self, domain: &str) -> Result<ResolvedRecord> {
        let record = match self.resolver.lookup_domain(domain) {
            Ok(record) => {
                self.record_resolve(domain, true);
                record
            }
            Err(e) => {
                self.record_resolve(domain, false);
                return Err(MessengerError::Dark(e));
            }
        };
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
            already: false,
        })
    }

    /// Revoke the node's own dark registration (owner-signed DHT tombstone
    /// plus local cache delete).
    pub async fn dark_revoke(&self) -> Result<()> {
        let identity = self.inbox.identity().ok_or(MessengerError::NoIdentity)?;
        self.resolver
            .remove_domain(identity.dark_address(), identity.signing_keypair())
            .map_err(MessengerError::Dark)
    }

    /// Process an onion payload delivered at the exit hop (delegates to the
    /// inbox core; see [`Inbox::handle_incoming`]).
    pub async fn handle_incoming(&self, peer_id: PeerId, payload: &[u8]) -> Result<String> {
        self.inbox.handle_incoming(peer_id, payload).await
    }

    /// Build an encrypted, signed outbound message for `address` (no send);
    /// see [`Inbox::build_outbound_message`].
    pub async fn build_outbound_message(
        &self,
        address: &str,
        text: &str,
    ) -> std::result::Result<Message, MessengerRpcError> {
        self.inbox.build_outbound_message(address, text).await
    }

    /// Spawn the non-blocking inbound delivery worker and return the bounded
    /// channel sender.
    ///
    /// `run_node` forwards `OnionMessageDelivered` payloads with `try_send`;
    /// when the queue (capacity [`INCOMING_CHANNEL_CAPACITY`]) is full the
    /// event is dropped with a `warn!` and counted by
    /// [`Self::record_dropped_incoming`], so a slow consumer can never stall
    /// the node's single P2P event loop.
    ///
    /// Up to [`INCOMING_CONCURRENCY`] messages are handled at once: each
    /// unknown sender costs a DHT lookup, and handling those strictly in
    /// order would let a burst of unknown senders delay legitimate traffic
    /// behind them (until the queue filled and dropped it).
    pub fn spawn_incoming_worker(self: &Arc<Self>) -> tokio::sync::mpsc::Sender<(PeerId, Vec<u8>)> {
        let (tx, mut rx) =
            tokio::sync::mpsc::channel::<(PeerId, Vec<u8>)>(INCOMING_CHANNEL_CAPACITY);
        let permits = Arc::new(tokio::sync::Semaphore::new(INCOMING_CONCURRENCY));
        let state = Arc::clone(self);
        tokio::spawn(async move {
            while let Some((peer_id, payload)) = rx.recv().await {
                // Acquire before spawning so at most INCOMING_CONCURRENCY
                // handlers exist; the channel absorbs the backlog.
                let permit = match Arc::clone(&permits).acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => break,
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    match state.handle_incoming(peer_id, &payload).await {
                        Ok(id) => info!("Messenger: onion message {id} delivered from {peer_id}"),
                        Err(e) => {
                            warn!("Messenger: failed to handle onion message from {peer_id}: {e}")
                        }
                    }
                });
            }
        });
        tx
    }

    /// Count an inbound message dropped because the delivery queue was full.
    pub fn record_dropped_incoming(&self) {
        self.dropped_incoming.fetch_add(1, Ordering::Relaxed);
    }

    /// Inbound messages dropped because the delivery queue was full.
    pub fn dropped_incoming(&self) -> u64 {
        self.dropped_incoming.load(Ordering::Relaxed)
    }

    /// Prime `target` in the onion directory: dial each advertised address,
    /// then poll the directory until the target appears (bounded 10 s wait).
    /// No-op when the target is already in the directory or no addresses
    /// are known.
    async fn ensure_peer_in_directory(
        &self,
        target: &PeerId,
        addresses: &[NetworkAddress],
    ) -> std::result::Result<(), MessengerRpcError> {
        let target_bytes = target.to_bytes();
        let ids = self
            .p2p
            .directory_node_ids()
            .await
            .map_err(|e| MessengerRpcError::P2P(e.to_string()))?;
        if ids.contains(&target_bytes) {
            return Ok(());
        }
        // Advertised addresses come from a signature-verified DHT record, but
        // they are still the peer's own (attacker-chosen) claim: filter out
        // undialable entries, duplicates and overlong lists before dialing.
        let addresses = sanitize_peer_addresses(addresses);
        if addresses.is_empty() {
            return Err(MessengerRpcError::P2P(format!(
                "target peer {target} is not in the onion directory and no dialable addresses are known"
            )));
        }

        for address in &addresses {
            let multiaddr = network_address_to_multiaddr(address);
            // Non-fatal: the directory poll below is the source of truth.
            let _ = self.p2p.add_address(*target, multiaddr.clone()).await;
            let _ = self.p2p.dial(multiaddr).await;
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let ids = self
                .p2p
                .directory_node_ids()
                .await
                .map_err(|e| MessengerRpcError::P2P(e.to_string()))?;
            if ids.contains(&target_bytes) {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err(MessengerRpcError::P2P(format!(
                    "target peer {target} did not appear in the onion directory within 10 s"
                )));
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    /// Record a resolve outcome in the DHT counters.
    fn record_resolve(&self, domain: &str, found: bool) {
        Self::record_resolve_in(&self.dht_counters, domain, found);
    }

    /// Record a resolve outcome into a shared counter set; also used by the
    /// inbound resolve observer so `dht-metrics` covers both directions.
    fn record_resolve_in(counters: &Mutex<DhtCounters>, domain: &str, found: bool) {
        let mut counters = counters.lock().expect("dht counters poisoned");
        counters.last_resolve_domain = Some(domain.to_string());
        counters.last_resolve_found = Some(found);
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

/// Parse a contact's stored multiaddr strings into network addresses;
/// Upper bound on peer-advertised addresses kept per contact/record.
///
/// A record may advertise any number of addresses; only the first few are
/// worth dialing.
const MAX_PEER_ADDRESSES: usize = 8;

/// Whether `ip` is loopback, private (RFC 1918 / ULA) or link-local.
fn is_local_or_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            v6.is_loopback()
                || (segments[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (segments[0] & 0xffc0) == 0xfe80 // fe80::/10 link local
        }
    }
}

/// Whether `address` is structurally dialable at all.
fn is_dialable(address: &NetworkAddress) -> bool {
    if address.port == 0 || address.ip.is_unspecified() || address.ip.is_multicast() {
        return false;
    }
    match address.ip {
        IpAddr::V4(v4) => !v4.is_broadcast(),
        IpAddr::V6(_) => true,
    }
}

/// Whether `QUDAG_STRICT_PEER_ADDRESSES` asks for hostile-network filtering.
fn strict_peer_addresses() -> bool {
    matches!(
        std::env::var("QUDAG_STRICT_PEER_ADDRESSES").as_deref(),
        Ok("1") | Ok("true")
    )
}

/// Sanitize peer-advertised addresses before they are persisted or dialed.
///
/// The addresses come from a DHT record: signature-verified (the peer's own
/// claim), but still attacker-chosen. Drop structurally unusable entries
/// (port 0, unspecified, multicast, broadcast), de-duplicate, and cap the
/// list so one record cannot fan a send out into many dials.
///
/// Loopback, private and link-local addresses are kept by default: single-host
/// and LAN deployments advertise exactly those. Set
/// `QUDAG_STRICT_PEER_ADDRESSES=1` on an untrusted network to drop them as
/// well, so a contact cannot induce dials into the host's own loopback or
/// private space.
fn sanitize_peer_addresses(addresses: &[NetworkAddress]) -> Vec<NetworkAddress> {
    sanitize_peer_addresses_with(addresses, strict_peer_addresses())
}

/// [`sanitize_peer_addresses`] with an explicit policy (testable).
fn sanitize_peer_addresses_with(addresses: &[NetworkAddress], strict: bool) -> Vec<NetworkAddress> {
    let mut out: Vec<NetworkAddress> = Vec::with_capacity(addresses.len().min(MAX_PEER_ADDRESSES));
    for address in addresses {
        if !is_dialable(address) || (strict && is_local_or_private(address.ip)) {
            continue;
        }
        if out.contains(address) {
            continue;
        }
        out.push(address.clone());
        if out.len() == MAX_PEER_ADDRESSES {
            break;
        }
    }
    out
}
/// entries that do not parse to an IP + TCP port are skipped.
fn contact_addresses_to_network(addresses: &[String]) -> Vec<NetworkAddress> {
    let parsed: Vec<NetworkAddress> = addresses
        .iter()
        .filter_map(|s| s.parse::<Multiaddr>().ok())
        .filter_map(|ma| multiaddr_to_network_address(&ma))
        .collect();
    sanitize_peer_addresses(&parsed)
}

/// Build a `/ip4|ip6/.../tcp/...` multiaddr from a [`NetworkAddress`].
fn network_address_to_multiaddr(address: &NetworkAddress) -> Multiaddr {
    let mut multiaddr = Multiaddr::from(address.ip);
    multiaddr.push(libp2p::multiaddr::Protocol::Tcp(address.port));
    multiaddr
}

#[async_trait::async_trait]
impl MessengerRpc for MessengerState {
    async fn identity_info(
        &self,
        name: Option<String>,
    ) -> std::result::Result<IdentityInfo, MessengerRpcError> {
        let identity = match self.identity() {
            Some(identity) => identity,
            None => match name {
                Some(name) => {
                    let app_peer_id = self.p2p.local_peer_id().await.to_base58();
                    let created = Arc::new(IdentityStore::load_or_create(
                        &self.data_dir,
                        &name,
                        &app_peer_id,
                    )?);
                    self.inbox.set_identity(Arc::clone(&created));
                    created
                }
                None => return Err(MessengerError::NoIdentity.into()),
            },
        };
        Ok(IdentityInfo::from_store(&identity))
    }

    async fn status(&self) -> std::result::Result<MessengerStatus, MessengerRpcError> {
        let identity = self.identity().map(|id| IdentityInfo::from_store(&id));
        let peers = self.p2p.connected_peers().await;
        let local_peer_id = self.p2p.local_peer_id().await;
        let node_role = if is_relay_peerid(&local_peer_id) {
            "relay"
        } else {
            "client"
        };
        let circuit_count = self
            .dht_counters
            .lock()
            .expect("dht counters poisoned")
            .circuits_built;
        Ok(MessengerStatus {
            identity,
            connected_peers: peers.iter().map(|p| p.to_base58()).collect(),
            circuit_count,
            node_role: node_role.to_string(),
            dropped_incoming: self.dropped_incoming(),
        })
    }

    async fn send_message(
        &self,
        address: &str,
        text: &str,
    ) -> std::result::Result<SendResult, MessengerRpcError> {
        // Recipient keys + circuit target: contact first, else the
        // DHT-resolved record.
        let (recipient_kem_pk, target) = match self.contacts().get(address).await {
            Some(contact) => {
                let kem_pk = contact.get_kem_key()?;
                let target = PeerId::from_str(&contact.peer_id)
                    .map_err(|e| MessengerRpcError::Other(format!("invalid contact peer id: {e}")))?;
                // Prime the directory from the contact's stored addresses so
                // the send survives kad dropping the A<->B connection.
                let stored = contact_addresses_to_network(&contact.addresses);
                let primed = !stored.is_empty()
                    && self.ensure_peer_in_directory(&target, &stored).await.is_ok();
                if !primed {
                    // Stored list empty or priming failed: fall back to a
                    // fresh DHT resolve.
                    let record = self.resolve(address).await?;
                    self.ensure_peer_in_directory(&target, &record.addresses).await?;
                }
                (kem_pk, target)
            }
            None => {
                let record = self.resolve(address).await?;
                let kem_pk = KemPublicKey::from_bytes(&record.kem_public_key)
                    .map_err(|e| {
                        MessengerRpcError::Domain(MessengerError::Crypto(format!(
                            "invalid record KEM key: {e}"
                        )))
                    })?;
                let target = PeerId::from_bytes(&record.app_peer_id)
                    .map_err(|e| MessengerRpcError::Other(format!("invalid record peer id: {e}")))?;
                self.ensure_peer_in_directory(&target, &record.addresses).await?;
                (kem_pk, target)
            }
        };

        let message = self
            .inbox
            .build_outbound_message_with(address, text, recipient_kem_pk)
            .await?;

        let circuit_id = self
            .p2p
            .build_onion_circuit_to_peer(target, 2)
            .await
            .map_err(|e| MessengerRpcError::P2P(e.to_string()))?;

        self.p2p
            .send_onion_payload(
                circuit_id,
                bincode::serialize(&message)
                    .map_err(|e| MessengerRpcError::Domain(MessengerError::Bincode(e)))?,
            )
            .await
            .map_err(|e| MessengerRpcError::P2P(e.to_string()))?;
        self.messages().add_outbox(message.clone()).await?;

        let hop_ids = self
            .p2p
            .circuit_hops(circuit_id)
            .await
            .map_err(|e| MessengerRpcError::P2P(e.to_string()))?;
        self.dht_counters
            .lock()
            .expect("dht counters poisoned")
            .circuits_built += 1;

        let circuit_hops = hop_ids
            .iter()
            .map(|hop| {
                PeerId::from_bytes(hop)
                    .map(|p| p.to_base58())
                    .unwrap_or_else(|_| hop.iter().map(|b| format!("{b:02x}")).collect())
            })
            .collect();
        Ok(SendResult {
            message_id: message.id,
            circuit_hops,
        })
    }

    async fn inbox(&self) -> std::result::Result<Vec<InboxEntry>, MessengerRpcError> {
        Ok(self
            .messages()
            .list_inbox()
            .await
            .into_iter()
            .map(|m| InboxEntry {
                id: m.id,
                from_address: m.from_address,
                to_address: m.to_address,
                timestamp: m.timestamp,
                read: m.read,
                read_at: m.read_at,
            })
            .collect())
    }

    async fn read_message(&self, index: usize) -> std::result::Result<ReadResult, MessengerRpcError> {
        self.inbox.read_message(index).await
    }

    async fn contacts_add(
        &self,
        address: &str,
        display_name: Option<String>,
    ) -> std::result::Result<Contact, MessengerRpcError> {
        let record = self.resolve(address).await?;
        let peer_id = PeerId::from_bytes(&record.app_peer_id)
            .map_err(|e| MessengerRpcError::Other(format!("invalid record peer id: {e}")))?;
        // Persist only sanitized addresses: they are re-dialed on every send.
        let addresses = sanitize_peer_addresses(&record.addresses)
            .iter()
            .map(|a| network_address_to_multiaddr(a).to_string())
            .collect();
        let contact = Contact::new(
            address.to_string(),
            display_name.unwrap_or_else(|| address.to_string()),
            peer_id.to_base58(),
            record.signing_public_key,
            record.kem_public_key,
            addresses,
        );
        self.contacts().add(contact.clone()).await?;
        Ok(contact)
    }

    async fn contacts_remove(&self, address: &str) -> std::result::Result<(), MessengerRpcError> {
        self.contacts().remove(address).await.map_err(MessengerRpcError::Domain)
    }

    async fn contacts_list(&self) -> std::result::Result<Vec<Contact>, MessengerRpcError> {
        Ok(self.contacts().list().await)
    }

    async fn dht_metrics(&self) -> DhtMetrics {
        let counters = self.dht_counters.lock().expect("dht counters poisoned");
        DhtMetrics {
            domains_registered: counters.domains_registered,
            last_resolve_domain: counters.last_resolve_domain.clone(),
            last_resolve_found: counters.last_resolve_found,
            quorum: 2,
        }
    }

    async fn dark_register(&self) -> std::result::Result<DarkStatus, MessengerRpcError> {
        let (_, already) = self.register_dark().await?;
        let mut status = self
            .dark_status()
            .await
            .ok_or(MessengerRpcError::Domain(MessengerError::NoIdentity))?;
        status.already = already;
        Ok(status)
    }

    async fn dark_revoke(&self) -> std::result::Result<(), MessengerRpcError> {
        self.dark_revoke().await.map_err(MessengerRpcError::Domain)
    }

    async fn dark_check(&self, domain: &str) -> std::result::Result<DarkCheckResult, MessengerRpcError> {
        match self.resolve(domain).await {
            Ok(record) => Ok(DarkCheckResult {
                domain: record.domain,
                found: true,
                peer_id: Some(
                    PeerId::from_bytes(&record.app_peer_id)
                        .map(|p| p.to_base58())
                        .unwrap_or_default(),
                ),
                signing_key_fingerprint: Some(key_fingerprint(&record.signing_public_key)),
                kem_key_length: Some(record.kem_public_key.len()),
                expires_at: Some(record.expires_at),
            }),
            Err(_) => Ok(DarkCheckResult {
                domain: domain.to_string(),
                found: false,
                peer_id: None,
                signing_key_fingerprint: None,
                kem_key_length: None,
                expires_at: None,
            }),
        }
    }

    async fn dark_status(&self) -> std::result::Result<DarkStatus, MessengerRpcError> {
        self.dark_status()
            .await
            .ok_or(MessengerRpcError::Domain(MessengerError::NoIdentity))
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

    #[test]
    fn sanitize_peer_addresses_drops_unusable_and_duplicates() {
        use std::net::Ipv4Addr;

        let addresses = vec![
            NetworkAddress::from_ip_port(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080),
            NetworkAddress::from_ip_port(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 0),
            NetworkAddress::from_ip_port(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 8080),
            NetworkAddress::from_ip_port(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 8080),
            NetworkAddress::from_ip_port(IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8)), 9090),
        ];
        let kept = sanitize_peer_addresses_with(&addresses, false);
        assert_eq!(kept.len(), 2, "unusable and duplicate entries dropped: {kept:?}");
        assert_eq!(kept[0].port, 8080);
        assert_eq!(kept[1].port, 9090);
    }

    #[test]
    fn sanitize_peer_addresses_strict_drops_private_ranges() {
        use std::net::Ipv4Addr;

        let addresses = vec![
            NetworkAddress::from_ip_port(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            NetworkAddress::from_ip_port(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 16)), 8080),
            NetworkAddress::from_ip_port(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 8080),
        ];
        // Default policy keeps loopback/private (single-host and LAN runs).
        assert_eq!(sanitize_peer_addresses_with(&addresses, false).len(), 3);
        // Strict policy drops them, keeping only the public address.
        let strict = sanitize_peer_addresses_with(&addresses, true);
        assert_eq!(strict.len(), 1);
        assert_eq!(strict[0].ip.to_string(), "8.8.8.8");
    }

    #[test]
    fn sanitize_peer_addresses_caps_the_list() {
        use std::net::Ipv4Addr;

        let addresses: Vec<NetworkAddress> = (1u8..=20)
            .map(|i| NetworkAddress::from_ip_port(IpAddr::V4(Ipv4Addr::new(8, 8, 8, i)), 8080))
            .collect();
        assert_eq!(
            sanitize_peer_addresses_with(&addresses, false).len(),
            MAX_PEER_ADDRESSES
        );
    }
}
