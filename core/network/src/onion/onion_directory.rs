//! Live onion directory: a bounded, peer-fed directory of node ids → ML-KEM-768 keys.
//!
//! This replaces the hardcoded `populate_dummy_nodes` source of truth. Nodes
//! are registered by the PeerConnected `OnionKey` exchange (see `p2p.rs`);
//! the key is the peer's libp2p `PeerId` raw bytes and the value is the peer's
//! ML-KEM-768 public key. Nothing in this module is seeded with hardcoded
//! topology — an empty directory means "no live peers known".

use super::{NodeFlags, NodeInfo};
use qudag_crypto::kem::PublicKey as KEMPublicKey;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Mutex as TokioMutex;

/// Default hard bound on the number of live nodes retained by a directory.
pub const DEFAULT_MAX_NODES: usize = 256;

/// Errors returned by the live directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnionDirectoryError {
    /// Directory is at capacity; the new node was not added.
    DirectoryFull { max_size: usize },
}

impl std::fmt::Display for OnionDirectoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OnionDirectoryError::DirectoryFull { max_size } => {
                write!(f, "live onion directory is full ({max_size} nodes)")
            }
        }
    }
}

impl std::error::Error for OnionDirectoryError {}

/// Live, bounded directory keyed by node id (libp2p `PeerId` bytes).
#[derive(Debug, Clone)]
pub struct OnionDirectory {
    /// Nodes keyed by node id, behind a mutex for concurrent async access.
    nodes: Arc<TokioMutex<HashMap<Vec<u8>, NodeInfo>>>,
    /// Maximum number of live nodes retained.
    max_size: usize,
}

impl OnionDirectory {
    /// Create an empty live directory with the given hard bound.
    pub fn new(max_size: usize) -> Self {
        Self {
            nodes: Arc::new(TokioMutex::new(HashMap::new())),
            max_size: max_size.max(1),
        }
    }

    /// Hard bound on the number of live nodes.
    pub fn max_size(&self) -> usize {
        self.max_size
    }

    /// Register (or refresh) a node.
    ///
    /// Re-registering an existing node id refreshes the stored public key and
    /// `last_seen` timestamp. Registering a new node when the directory is
    /// full fails with [`OnionDirectoryError::DirectoryFull`] and leaves the
    /// directory unchanged.
    pub async fn register_node(
        &self,
        node_id: Vec<u8>,
        public_key: KEMPublicKey,
    ) -> Result<(), OnionDirectoryError> {
        let mut nodes = self.nodes.lock().await;

        if let Some(info) = nodes.get_mut(&node_id) {
            info.public_key = public_key;
            info.last_seen = Instant::now();
            return Ok(());
        }

        if nodes.len() >= self.max_size {
            return Err(OnionDirectoryError::DirectoryFull {
                max_size: self.max_size,
            });
        }

        let info = NodeInfo {
            id: node_id.clone(),
            public_key,
            address: String::new(),
            bandwidth: 0, // uniform selection fallback (no per-node measurement yet)
            uptime: std::time::Duration::from_secs(0),
            flags: NodeFlags {
                guard: true,
                exit: true,
                directory: false,
                fast: false,
                stable: true,
            },
            last_seen: Instant::now(),
        };
        nodes.insert(node_id, info);
        Ok(())
    }

    /// Insert a fully-formed node record (e.g. dummy nodes); replaces any existing entry.
    pub async fn insert_node(&self, node_id: Vec<u8>, info: NodeInfo) {
        let mut nodes = self.nodes.lock().await;
        nodes.insert(node_id, info);
    }

    /// Register a node with an explicit address (e.g. a known multiaddr).
    pub async fn register_node_with_address(
        &self,
        node_id: Vec<u8>,
        public_key: KEMPublicKey,
        address: String,
    ) -> Result<(), OnionDirectoryError> {
        self.register_node(node_id.clone(), public_key).await?;
        let mut nodes = self.nodes.lock().await;
        if let Some(info) = nodes.get_mut(&node_id) {
            info.address = address;
        }
        Ok(())
    }

    /// Get the ML-KEM-768 public key for a node, if present.
    pub async fn get_public_key(&self, node_id: &[u8]) -> Option<KEMPublicKey> {
        let nodes = self.nodes.lock().await;
        nodes.get(node_id).map(|info| info.public_key.clone())
    }

    /// Get a full node record, if present.
    pub async fn get_node(&self, node_id: &[u8]) -> Option<NodeInfo> {
        let nodes = self.nodes.lock().await;
        nodes.get(node_id).cloned()
    }

    /// Remove a node from the directory. Returns true if it was present.
    pub async fn remove_node(&self, node_id: &[u8]) -> bool {
        let mut nodes = self.nodes.lock().await;
        nodes.remove(node_id).is_some()
    }

    /// All live nodes, sorted deterministically by `(last_seen, id)` so that
    /// repeated calls over the same set return the same order.
    pub async fn nodes(&self) -> Vec<NodeInfo> {
        let nodes = self.nodes.lock().await;
        let mut all: Vec<NodeInfo> = nodes.values().cloned().collect();
        all.sort_by(|a, b| a.last_seen.cmp(&b.last_seen).then_with(|| a.id.cmp(&b.id)));
        all
    }

    /// Number of live nodes.
    pub async fn len(&self) -> usize {
        self.nodes.lock().await.len()
    }

    /// Whether the directory is empty.
    pub async fn is_empty(&self) -> bool {
        self.nodes.lock().await.is_empty()
    }
}

/// Encode one `QuDagRequest::OnionKey` payload.
///
/// Layout (length-prefixed, not fixed offsets, so the exact PeerId width is
/// not assumed):
/// `[4-byte BE node_id length][node_id bytes][4-byte BE key length][public key]`.
pub fn encode_onion_key(node_id: &[u8], public_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + node_id.len() + 4 + public_key.len());
    out.extend_from_slice(&(node_id.len() as u32).to_be_bytes());
    out.extend_from_slice(node_id);
    out.extend_from_slice(&(public_key.len() as u32).to_be_bytes());
    out.extend_from_slice(public_key);
    out
}

/// Decode one `QuDagRequest::OnionKey` payload.
pub fn decode_onion_key(bytes: &[u8]) -> Result<(Vec<u8>, KEMPublicKey), String> {
    if bytes.len() < 4 {
        return Err("OnionKey payload too short for node id length".into());
    }
    let node_id_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if bytes.len() < 4 + node_id_len {
        return Err("OnionKey payload truncated in node id".into());
    }
    let node_id = bytes[4..4 + node_id_len].to_vec();
    let rest = &bytes[4 + node_id_len..];
    if rest.len() < 4 {
        return Err("OnionKey payload too short for public key length".into());
    }
    let pk_len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    if rest.len() < 4 + pk_len {
        return Err("OnionKey payload truncated in public key".into());
    }
    let public_key = KEMPublicKey::from_bytes(&rest[4..4 + pk_len])
        .map_err(|e| format!("Invalid ML-KEM public key in OnionKey: {e}"))?;
    Ok((node_id, public_key))
}
