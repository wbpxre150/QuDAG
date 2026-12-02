//! Contacts store: known peers with their verified public keys, persisted as
//! pretty JSON at `<data_dir>/messenger/contacts.json`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use qudag_crypto::kem::PublicKey as KemPublicKey;
use qudag_crypto::ml_dsa::MlDsaPublicKey;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::fsutil;
use crate::{epoch_secs, MESSENGER_DIR, MessengerError, Result};

/// Name of the persisted contacts file.
pub const CONTACTS_FILE: &str = "contacts.json";

/// A contact: a known peer with its verified public keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    /// Dark address (e.g. "alice.dark").
    pub dark_address: String,
    /// Display name.
    pub display_name: String,
    /// Base58 libp2p PeerId of the contact's node.
    pub peer_id: String,
    /// ML-DSA public key bytes (1952), for signature verification.
    pub public_signing_key: Vec<u8>,
    /// ML-KEM public key bytes (1184), for encryption.
    pub public_kem_key: Vec<u8>,
    /// Advertised network addresses as multiaddr strings (e.g.
    /// `/ip4/1.2.3.4/tcp/5678`), captured from the resolved DHT record at
    /// `contacts add`. Used to prime the onion directory when sending to
    /// the contact. Empty for contacts stored before this field existed.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Reputation score (0.0 - 1.0).
    pub reputation: f64,
    /// When the contact was first added, epoch seconds.
    pub first_contact: i64,
    /// Last time the contact was seen, epoch seconds.
    pub last_seen: Option<i64>,
}

impl Contact {
    /// Create a new contact with neutral reputation.
    pub fn new(
        dark_address: String,
        display_name: String,
        peer_id: String,
        public_signing_key: Vec<u8>,
        public_kem_key: Vec<u8>,
        addresses: Vec<String>,
    ) -> Self {
        Self {
            dark_address,
            display_name,
            peer_id,
            public_signing_key,
            public_kem_key,
            addresses,
            reputation: 0.5,
            first_contact: epoch_secs(),
            last_seen: None,
        }
    }

    /// The contact's ML-DSA public key.
    pub fn get_signing_key(&self) -> Result<MlDsaPublicKey> {
        MlDsaPublicKey::from_bytes(&self.public_signing_key)
            .map_err(|e| MessengerError::Crypto(format!("invalid signing key: {e}")))
    }

    /// The contact's ML-KEM public key.
    pub fn get_kem_key(&self) -> Result<KemPublicKey> {
        KemPublicKey::from_bytes(&self.public_kem_key)
            .map_err(|e| MessengerError::Crypto(format!("invalid KEM key: {e}")))
    }

    /// Record that the contact was just seen.
    pub fn update_last_seen(&mut self) {
        self.last_seen = Some(epoch_secs());
    }
}

/// In-memory contacts map persisted as JSON.
pub struct ContactStore {
    contacts: Arc<RwLock<HashMap<String, Contact>>>,
    dir: PathBuf,
}

impl ContactStore {
    /// Open (or initialize) the contacts store under `<data_dir>/messenger/`.
    pub async fn new(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join(MESSENGER_DIR);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(CONTACTS_FILE);
        let contacts = match std::fs::read(&path) {
            Ok(bytes) => {
                let list: Vec<Contact> = serde_json::from_slice(&bytes)?;
                list.into_iter()
                    .map(|c| (c.dark_address.clone(), c))
                    .collect()
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(MessengerError::Io(e)),
        };
        Ok(Self {
            contacts: Arc::new(RwLock::new(contacts)),
            dir,
        })
    }

    fn save(&self, contacts: &HashMap<String, Contact>) -> Result<()> {
        let list: Vec<&Contact> = contacts.values().collect();
        let bytes = serde_json::to_vec_pretty(&list)?;
        fsutil::atomic_replace(&self.dir, CONTACTS_FILE, &bytes)?;
        Ok(())
    }

    /// Add a contact; fails if the dark address already exists.
    pub async fn add(&self, contact: Contact) -> Result<()> {
        let mut contacts = self.contacts.write().await;
        if contacts.contains_key(&contact.dark_address) {
            return Err(MessengerError::ContactExists(contact.dark_address));
        }
        contacts.insert(contact.dark_address.clone(), contact);
        self.save(&contacts)
    }

    /// Get a contact by dark address.
    pub async fn get(&self, dark_address: &str) -> Option<Contact> {
        self.contacts.read().await.get(dark_address).cloned()
    }

    /// Remove a contact; fails if not found.
    pub async fn remove(&self, dark_address: &str) -> Result<()> {
        let mut contacts = self.contacts.write().await;
        contacts
            .remove(dark_address)
            .ok_or_else(|| MessengerError::ContactNotFound(dark_address.to_string()))?;
        self.save(&contacts)
    }

    /// List all contacts.
    pub async fn list(&self) -> Vec<Contact> {
        self.contacts.read().await.values().cloned().collect()
    }

    /// Stamp the contact as just seen; fails if it is unknown.
    pub async fn update_last_seen(&self, dark_address: &str) -> Result<()> {
        let mut contacts = self.contacts.write().await;
        let contact = contacts
            .get_mut(dark_address)
            .ok_or_else(|| MessengerError::ContactNotFound(dark_address.to_string()))?;
        contact.update_last_seen();
        self.save(&contacts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qudag_crypto::ml_kem::MlKem768;
    use qudag_crypto::MlDsaKeyPair;

    fn test_contact(address: &str) -> Contact {
        let mut rng = rand::thread_rng();
        let kp = MlDsaKeyPair::generate(&mut rng).expect("ml-dsa");
        let (kem_pk, _kem_sk) = MlKem768::keygen().expect("ml-kem");
        Contact::new(
            address.to_string(),
            "Display".to_string(),
            "peer-id".to_string(),
            kp.public_key().to_vec(),
            kem_pk.as_bytes().to_vec(),
            vec![],
        )
    }

    #[test]
    fn contact_deserializes_without_addresses_field() {
        // Old contact files predate the `addresses` field: they must still
        // load, defaulting to an empty address list.
        let mut rng = rand::thread_rng();
        let kp = MlDsaKeyPair::generate(&mut rng).expect("ml-dsa");
        let (kem_pk, _kem_sk) = MlKem768::keygen().expect("ml-kem");
        let json = serde_json::json!({
            "dark_address": "old.dark",
            "display_name": "Old",
            "peer_id": "peer-id",
            "public_signing_key": kp.public_key().to_vec(),
            "public_kem_key": kem_pk.as_bytes().to_vec(),
            "reputation": 0.5,
            "first_contact": 123,
            "last_seen": null,
        });
        let contact: Contact = serde_json::from_value(json).expect("deserialize old format");
        assert!(contact.addresses.is_empty());
    }

    #[tokio::test]
    async fn contact_store_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ContactStore::new(dir.path()).await.expect("open");
        assert!(store.list().await.is_empty());

        let alice = test_contact("alice.dark");
        let bob = test_contact("bob.dark");
        store.add(alice.clone()).await.expect("add alice");
        store.add(bob.clone()).await.expect("add bob");
        assert_eq!(store.list().await.len(), 2);
        assert_eq!(
            store.get("alice.dark").await.expect("get").display_name,
            "Display"
        );

        // Duplicate add is rejected.
        assert!(matches!(
            store.add(test_contact("alice.dark")).await.unwrap_err(),
            MessengerError::ContactExists(_)
        ));

        // Remove works; removing a missing contact fails.
        store.remove("bob.dark").await.expect("remove bob");
        assert_eq!(store.list().await.len(), 1);
        assert!(matches!(
            store.remove("bob.dark").await.unwrap_err(),
            MessengerError::ContactNotFound(_)
        ));

        // Reopen: everything persists.
        let reloaded = ContactStore::new(dir.path()).await.expect("reopen");
        let list = reloaded.list().await;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].dark_address, "alice.dark");
        assert_eq!(list[0].public_signing_key, alice.public_signing_key);
        assert_eq!(list[0].public_kem_key, alice.public_kem_key);
        assert_eq!(list[0].first_contact, alice.first_contact);

        // Key accessors work.
        let contact = reloaded.get("alice.dark").await.expect("get");
        assert_eq!(
            contact.get_signing_key().expect("signing key").as_bytes(),
            alice.public_signing_key
        );
        assert_eq!(
            contact.get_kem_key().expect("kem key").as_bytes(),
            alice.public_kem_key
        );
    }
}
