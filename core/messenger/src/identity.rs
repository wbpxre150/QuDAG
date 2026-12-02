//! Node identity: dark address + ML-DSA signing keypair + ML-KEM keypair,
//! persisted atomically (mode 0600) as JSON at
//! `<data_dir>/messenger/identity.json`.
//!
//! The identity is minted on first use and immutable afterwards: a stored
//! identity is only accepted when its dark address matches the requested name.

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use libp2p::PeerId;
use qudag_crypto::kem::{PublicKey as KemPublicKey, SecretKey as KemSecretKey};
use qudag_crypto::ml_kem::MlKem768;
use qudag_crypto::{MlDsaKeyPair, MlDsaPublicKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::fsutil;
use crate::{epoch_secs, MessengerError, Result};

/// Directory (under the node data dir) holding all messenger state.
pub const MESSENGER_DIR: &str = "messenger";

/// Name of the persisted identity file inside the messenger dir.
pub const IDENTITY_FILE: &str = "identity.json";

/// Persisted node identity with quantum-resistant keys.
#[derive(Clone, Serialize, Deserialize)]
pub struct NodeIdentity {
    /// Dark address, e.g. "alice.dark"
    pub dark_address: String,
    /// Base58 libp2p PeerId of the node's persistent swarm identity.
    pub app_peer_id: String,
    /// ML-DSA public key bytes (1952).
    pub signing_public_key: Vec<u8>,
    /// ML-DSA secret key bytes (4032).
    pub signing_private_key: Vec<u8>,
    /// ML-KEM public key bytes (1184).
    pub kem_public_key: Vec<u8>,
    /// ML-KEM secret key bytes (2400).
    pub kem_private_key: Vec<u8>,
    /// Creation time, epoch seconds.
    pub created_at: i64,
}

impl std::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("dark_address", &self.dark_address)
            .field("app_peer_id", &self.app_peer_id)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Loaded identity with its live keypairs.
#[derive(Debug)]
pub struct IdentityStore {
    identity: NodeIdentity,
    signing_keypair: MlDsaKeyPair,
    kem_public_key: KemPublicKey,
    kem_secret_key: KemSecretKey,
    path: PathBuf,
}

impl IdentityStore {
    /// Load the identity from `<data_dir>/messenger/identity.json`, creating
    /// and persisting a new one on first run.
    ///
    /// `name` becomes the dark address (`{name}.dark`); `app_peer_id` must be
    /// a valid base58 libp2p PeerId. If an identity is already stored and its
    /// dark address differs from `{name}.dark`, the identity is immutable and
    /// a [`MessengerError::IdentityMismatch`] is returned.
    pub fn load_or_create(data_dir: &Path, name: &str, app_peer_id: &str) -> Result<Self> {
        PeerId::from_str(app_peer_id)
            .map_err(|e| MessengerError::Crypto(format!("invalid app_peer_id {app_peer_id}: {e}")))?;

        let dir = data_dir.join(MESSENGER_DIR);
        fs::create_dir_all(&dir)?;
        let path = dir.join(IDENTITY_FILE);
        let expected_address = format!("{name}.dark");

        let identity = match fs::read(&path) {
            Ok(bytes) => Self::parse_identity(&bytes, &path, &expected_address)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let created = Self::generate(&expected_address, app_peer_id)?;
                let bytes = serde_json::to_vec_pretty(&created)?;
                if fsutil::atomic_create(&dir, IDENTITY_FILE, &bytes)? {
                    created
                } else {
                    // A concurrent first-start won: adopt and validate its file.
                    Self::parse_identity(&fs::read(&path)?, &path, &expected_address)?
                }
            }
            Err(e) => return Err(MessengerError::Io(e)),
        };

        Self::from_identity(identity, path)
    }

    /// Load the persisted identity without creating one.
    ///
    /// Returns `Ok(None)` when no identity file exists yet; the identity is
    /// created on first `messenger identity --name <n>`, not at node start.
    pub fn load(data_dir: &Path) -> Result<Option<Self>> {
        let path = data_dir.join(MESSENGER_DIR).join(IDENTITY_FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(MessengerError::Io(e)),
        };
        let identity = serde_json::from_slice::<NodeIdentity>(&bytes)?;
        Ok(Some(Self::from_identity(identity, path)?))
    }

    /// Parse a persisted identity and enforce the dark-address match.
    fn parse_identity(bytes: &[u8], path: &Path, expected_address: &str) -> Result<NodeIdentity> {
        let identity = serde_json::from_slice::<NodeIdentity>(bytes)?;
        if identity.dark_address != expected_address {
            return Err(MessengerError::IdentityMismatch {
                path: path.display().to_string(),
                stored: identity.dark_address,
                requested: expected_address.to_string(),
            });
        }
        Ok(identity)
    }

    /// Mint a fresh identity (ML-DSA + ML-KEM keypairs).
    fn generate(dark_address: &str, app_peer_id: &str) -> Result<NodeIdentity> {
        let mut rng = OsRng;
        let signing_keypair = MlDsaKeyPair::generate(&mut rng)
            .map_err(|e| MessengerError::Crypto(format!("failed to generate signing keypair: {e}")))?;
        let (kem_public, kem_secret) = MlKem768::keygen()
            .map_err(|e| MessengerError::Crypto(format!("failed to generate KEM keypair: {e}")))?;

        let identity = NodeIdentity {
            dark_address: dark_address.to_string(),
            app_peer_id: app_peer_id.to_string(),
            signing_public_key: signing_keypair.public_key().to_vec(),
            signing_private_key: signing_keypair.secret_key().to_vec(),
            kem_public_key: kem_public.as_bytes().to_vec(),
            kem_private_key: kem_secret.as_bytes().to_vec(),
            created_at: epoch_secs(),
        };
        // Drop the signing keypair (and its secret) once the bytes are copied.
        drop(signing_keypair);
        Ok(identity)
    }

    /// Rebuild live keypairs from a parsed identity.
    ///
    /// QuDAG's `MlDsaKeyPair::from_bytes` takes `(public_key, secret_key)`.
    fn from_identity(identity: NodeIdentity, path: PathBuf) -> Result<Self> {
        let signing_keypair =
            MlDsaKeyPair::from_bytes(&identity.signing_public_key, &identity.signing_private_key)
                .map_err(|e| {
                    MessengerError::Crypto(format!("failed to reconstruct signing keypair: {e}"))
                })?;
        let kem_public_key = KemPublicKey::from_bytes(&identity.kem_public_key)
            .map_err(|e| MessengerError::Crypto(format!("failed to reconstruct KEM public key: {e}")))?;
        let kem_secret_key = KemSecretKey::from_bytes(&identity.kem_private_key)
            .map_err(|e| MessengerError::Crypto(format!("failed to reconstruct KEM secret key: {e}")))?;

        Ok(Self {
            identity,
            signing_keypair,
            kem_public_key,
            kem_secret_key,
            path,
        })
    }

    /// The persisted identity.
    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    /// The node's dark address.
    pub fn dark_address(&self) -> &str {
        &self.identity.dark_address
    }

    /// The node's base58 app peer id.
    pub fn app_peer_id(&self) -> &str {
        &self.identity.app_peer_id
    }

    /// The live ML-DSA signing keypair.
    pub fn signing_keypair(&self) -> &MlDsaKeyPair {
        &self.signing_keypair
    }

    /// The signing ML-DSA public key.
    pub fn signing_public_key(&self) -> Result<MlDsaPublicKey> {
        self.signing_keypair
            .to_public_key()
            .map_err(|e| MessengerError::Crypto(format!("failed to load signing public key: {e}")))
    }

    /// A clone of the ML-KEM public key (for sharing with contacts/DHT).
    pub fn kem_public_key(&self) -> KemPublicKey {
        self.kem_public_key.clone()
    }

    /// The ML-KEM secret key (decapsulation only; never share).
    pub fn kem_secret_key(&self) -> &KemSecretKey {
        &self.kem_secret_key
    }

    /// Path of the persisted identity file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MessengerCrypto;
    use std::os::unix::fs::PermissionsExt;

    fn test_peer_id() -> String {
        let kp = libp2p::identity::Keypair::generate_ed25519();
        PeerId::from(kp.public()).to_base58()
    }

    #[test]
    fn identity_persist_reload_byte_stable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let peer_id = test_peer_id();

        let store = IdentityStore::load_or_create(dir.path(), "alice", &peer_id).expect("create");
        let first = store.identity().clone();
        assert_eq!(first.dark_address, "alice.dark");
        assert_eq!(first.app_peer_id, peer_id);
        assert_eq!(first.signing_public_key.len(), 1952);
        assert_eq!(first.signing_private_key.len(), 4032);
        assert_eq!(first.kem_public_key.len(), 1184);
        assert_eq!(first.kem_private_key.len(), 2400);

        // The persisted file is 0600.
        let mode = std::fs::metadata(store.path())
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        drop(store);

        // Reload: same keys, same dark address, same creation time.
        let reloaded = IdentityStore::load_or_create(dir.path(), "alice", &peer_id).expect("reload");
        let second = reloaded.identity().clone();
        assert_eq!(first.dark_address, second.dark_address);
        assert_eq!(first.signing_public_key, second.signing_public_key);
        assert_eq!(first.signing_private_key, second.signing_private_key);
        assert_eq!(first.kem_public_key, second.kem_public_key);
        assert_eq!(first.kem_private_key, second.kem_private_key);
        assert_eq!(first.created_at, second.created_at);

        // The reloaded keypair still signs and verifies.
        let pk = reloaded.signing_public_key().expect("public key");
        let sig = MessengerCrypto::sign(reloaded.signing_keypair(), b"reload check").expect("sign");
        assert!(MessengerCrypto::verify(&pk, b"reload check", &sig).expect("verify"));
    }

    #[test]
    fn identity_name_mismatch_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let peer_id = test_peer_id();
        IdentityStore::load_or_create(dir.path(), "alice", &peer_id).expect("create");
        let err = IdentityStore::load_or_create(dir.path(), "bob", &peer_id).unwrap_err();
        assert!(matches!(err, MessengerError::IdentityMismatch { .. }));
    }

    #[test]
    fn identity_invalid_peer_id_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = IdentityStore::load_or_create(dir.path(), "alice", "not-a-peer-id").unwrap_err();
        assert!(matches!(err, MessengerError::Crypto(_)));
    }
}
