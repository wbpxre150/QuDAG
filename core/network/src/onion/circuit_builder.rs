//! Client-side circuit builder: builds circuits over onion cells.
//!
//! `build_circuit(num_hops)` picks hops from the live directory (never from a
//! hardcoded list), sends a CREATE cell to the first hop, waits for the
//! CREATED response (bounded timeout), derives the per-hop symmetric key, and
//! then EXTENDs hop by hop. All crypto is `qudag_crypto::ml_kem::MlKem768`
//! plus the ring-HKDF [`super::derive_symmetric_key`] in `onion.rs`.
//!
//! The circuit manager bookkeeping (1 circuit/s rate limit, max 100 circuits,
//! 600 s lifetime, 300 s rotation) lives in `CircuitManager` and is enforced
//! through [`CircuitManager::add_circuit`].

use super::{derive_symmetric_key, DirectoryClient, OnionError, CircuitManager, Circuit, CircuitState};
use super::cells::{
    Cell, CellCommand, CreatedPayload, CreatePayload, ExtendedPayload, ExtendPayload, HandshakeType,
    RelayCommand, RelayPayload,
};
use crate::node_role::is_relay_peerid;
use crate::p2p::P2PHandle;
use libp2p::Multiaddr;
use libp2p::PeerId as LibP2PPeerId;
use qudag_crypto::kem::Ciphertext;
use qudag_crypto::ml_kem::MlKem768;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::rand::{SecureRandom, SystemRandom};
use rand::Rng;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex as TokioMutex;
use tracing::warn;

/// Bounds the wait for a cell response (bounded timeout, no unbounded waits).
const DEFAULT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Client-side circuit builder.
#[derive(Clone)]
pub struct CircuitBuilder {
    /// Live directory for hop selection (never dummies).
    directory: Arc<DirectoryClient>,
    /// Circuit manager holding v2 bookkeeping (rate limit, capacity, lifetime).
    circuit_manager: Arc<TokioMutex<CircuitManager>>,
    /// P2P handle used to send cells.
    p2p_handle: P2PHandle,
    /// Shared cell reception manager (created/waited cells arrive here).
    cell_reception: Arc<super::cell_events::CellReceptionManager>,
    /// Bounded wait for each cell response.
    wait_timeout: Duration,
}

impl CircuitBuilder {
    /// Create a builder.
    pub fn new(
        directory: Arc<DirectoryClient>,
        circuit_manager: Arc<TokioMutex<CircuitManager>>,
        p2p_handle: P2PHandle,
        cell_reception: Arc<super::cell_events::CellReceptionManager>,
        wait_timeout: Duration,
    ) -> Self {
        Self {
            directory,
            circuit_manager,
            p2p_handle,
            cell_reception,
            wait_timeout: wait_timeout.max(Duration::from_millis(1)),
        }
    }

    /// Default builder with a 5 s bounded wait per cell.
    pub fn with_default_timeout(
        directory: Arc<DirectoryClient>,
        circuit_manager: Arc<TokioMutex<CircuitManager>>,
        p2p_handle: P2PHandle,
        cell_reception: Arc<super::cell_events::CellReceptionManager>,
    ) -> Self {
        Self::new(
            directory,
            circuit_manager,
            p2p_handle,
            cell_reception,
            DEFAULT_WAIT_TIMEOUT,
        )
    }

    /// Build a circuit with `num_hops` hops.
    ///
    /// Hops are picked from the live directory (never the dummy list),
    /// oldest-seen first for deterministic selection. The circuit is registered
    /// in the `CircuitManager` (enforcing the 1/s rate limit and 100-circuit
    /// cap), built hop by hop, and activated.
    pub async fn build_circuit(&self, num_hops: usize) -> Result<u64, OnionError> {
        if num_hops < 1 {
            return Err(OnionError::RouteError(
                "circuit requires at least 1 hop".into(),
            ));
        }

        // Phase 4b (connection hygiene): make room for the circuit hops
        // before building, evicting the least-valuable DHT connections when
        // the swarm has too few connections for the required hops.
        let connected_count = self.p2p_handle.connected_peers().await.len();
        if connected_count < num_hops {
            let needed_slots = num_hops - connected_count;
            match self.p2p_handle.evict_dht_connections(needed_slots).await {
                Ok(result) => {
                    if !result.met_target(needed_slots) {
                        warn!(
                            "DHT eviction freed {} slots, needed {}; proceeding anyway",
                            result.evicted_count, needed_slots
                        );
                    }
                }
                Err(e) => {
                    warn!("DHT eviction unavailable ({}); proceeding anyway", e);
                }
            }
        }

        // Hop selection: live directory nodes only (never dummies).
        let mut candidates = self.directory.nodes().await;
        candidates.retain(|n| n.last_seen.elapsed() < Duration::from_secs(3600));
        if candidates.len() < num_hops {
            return Err(OnionError::RouteError(format!(
                "not enough live nodes in directory: have {}, need {}",
                candidates.len(),
                num_hops
            )));
        }
        let hops: Vec<Vec<u8>> = candidates.into_iter().take(num_hops).map(|n| n.id).collect();

        self.build_circuit_with_hops(hops).await
    }

    /// Build a circuit whose final hop is the chosen recipient `target`.
    ///
    /// Intermediates are picked from the live directory (same freshness
    /// filter as [`Self::build_circuit`]), relay-prefixed peers first,
    /// excluding the target and the local peer. The target must already be
    /// in the directory (prime it with [`Self::ensure_peer_in_directory`]).
    /// The CREATE/EXTEND/activate flow and the rate-limit/capacity
    /// bookkeeping are identical to [`Self::build_circuit`].
    pub async fn build_circuit_to_peer(
        &self,
        target: &LibP2PPeerId,
        num_hops: usize,
    ) -> Result<u64, OnionError> {
        if num_hops < 2 {
            return Err(OnionError::RouteError(
                "circuit to a destination requires at least 2 hops".into(),
            ));
        }

        let target_bytes = target.to_bytes();
        let local_bytes = self.p2p_handle.local_peer_id().await.to_bytes();

        // The target must already be a known directory node (prime it first).
        let nodes = self.directory.nodes().await;
        if !nodes.iter().any(|n| n.id == target_bytes) {
            return Err(OnionError::RouteError(format!(
                "target peer {} is not in the onion directory; prime it first with ensure_peer_in_directory",
                target
            )));
        }

        // Hop selection: live directory nodes only (never dummies), same
        // freshness filter as build_circuit, excluding the target and the
        // local peer.
        let mut candidates: Vec<_> = nodes
            .into_iter()
            .filter(|n| {
                n.last_seen.elapsed() < Duration::from_secs(3600)
                    && n.id != target_bytes
                    && n.id != local_bytes
            })
            .collect();
        // Relay-prefixed peers first, then deterministic (oldest-seen first).
        candidates.sort_by(|a, b| {
            let a_relay = LibP2PPeerId::from_bytes(&a.id)
                .map(|p| is_relay_peerid(&p))
                .unwrap_or(false);
            let b_relay = LibP2PPeerId::from_bytes(&b.id)
                .map(|p| is_relay_peerid(&p))
                .unwrap_or(false);
            b_relay
                .cmp(&a_relay)
                .then_with(|| a.last_seen.cmp(&b.last_seen).then_with(|| a.id.cmp(&b.id)))
        });
        let intermediate_count = num_hops - 1;
        if candidates.len() < intermediate_count {
            return Err(OnionError::RouteError(format!(
                "not enough live nodes in directory for intermediates: have {}, need {}",
                candidates.len(),
                intermediate_count
            )));
        }
        let mut hops: Vec<Vec<u8>> =
            candidates.into_iter().take(intermediate_count).map(|n| n.id).collect();
        hops.push(target_bytes);

        self.build_circuit_with_hops(hops).await
    }

    /// Prime `target` in the live onion directory.
    ///
    /// The directory is only fed by the `QuDagRequest::OnionKey` exchange on
    /// connect, so each advertised address is added to the Kademlia table and
    /// dialed, then the directory is polled until the target appears (bounded
    /// 10 s wait).
    pub async fn ensure_peer_in_directory(
        &self,
        target: &LibP2PPeerId,
        addresses: &[Multiaddr],
    ) -> Result<(), OnionError> {
        for addr in addresses {
            if let Err(e) = self.p2p_handle.add_address(*target, addr.clone()).await {
                warn!("ensure_peer_in_directory: add_address failed for {}: {e}", target);
            }
            if let Err(e) = self.p2p_handle.dial(addr.clone()).await {
                warn!("ensure_peer_in_directory: dial failed for {}: {e}", addr);
            }
        }

        let target_bytes = target.to_bytes();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let ids = self
                .p2p_handle
                .directory_node_ids()
                .await
                .map_err(|e| OnionError::RouteError(format!("failed to read directory: {e}")))?;
            if ids.contains(&target_bytes) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(OnionError::RouteError(format!(
                    "target peer {} did not appear in the onion directory within 10 s",
                    target
                )));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Register, build (CREATE/EXTEND per hop) and activate a circuit for an
    /// explicit hop list. Shared by [`Self::build_circuit`] and
    /// [`Self::build_circuit_to_peer`].
    async fn build_circuit_with_hops(&self, hops: Vec<Vec<u8>>) -> Result<u64, OnionError> {
        // Wire id is u32; the internal manager id is the same value as u64.
        let circuit_id_u32 = rand::thread_rng().gen::<u32>();
        let circuit_id = circuit_id_u32 as u64;

        // Register the circuit in the manager (rate limit + capacity enforced).
        let circuit = Circuit {
            id: circuit_id,
            hops: hops.clone(),
            state: CircuitState::Building,
            created_at: Instant::now(),
            last_activity: Instant::now(),
            bandwidth_used: 0,
            quality_score: 1.0,
            hop_keys: Vec::new(),
        };
        {
            let mut manager = self.circuit_manager.lock().await;
            manager.add_circuit(circuit)?;
        }

        // First hop: CREATE + CREATED + handshake.
        let first_hop_key = match self.create_first_hop(circuit_id, &hops[0]).await {
            Ok(key) => key,
            Err(e) => {
                self.remove_circuit(circuit_id).await;
                return Err(e);
            }
        };
        self.set_hop_keys(circuit_id, vec![first_hop_key]).await;

        // Subsequent hops: EXTEND hop by hop.
        for hop_id in &hops[1..] {
            let hop_keys = self.current_hop_keys(circuit_id).await;
            let key = match self.extend_circuit(circuit_id, hop_id, &hop_keys).await {
                Ok(key) => key,
                Err(e) => {
                    self.remove_circuit(circuit_id).await;
                    return Err(e);
                }
            };
            let mut hop_keys = hop_keys;
            hop_keys.push(key);
            self.set_hop_keys(circuit_id, hop_keys).await;
        }

        // Activate.
        {
            let mut manager = self.circuit_manager.lock().await;
            manager.activate_circuit(circuit_id)?;
        }

        Ok(circuit_id)
    }

    /// Send a CREATE cell to the first hop and wait for the CREATED response.
    async fn create_first_hop(
        &self,
        circuit_id: u64,
        first_hop: &[u8],
    ) -> Result<[u8; 32], OnionError> {
        let (public_key, secret_key) = MlKem768::keygen()
            .map_err(|e| OnionError::MLKEMError(format!("Keygen failed: {e}")))?;

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| OnionError::RouteError("system clock error".into()))?
            .as_secs();

        let create_payload = CreatePayload {
            mlkem_public_key: public_key.as_bytes().to_vec(),
            handshake_type: HandshakeType::MlKem768,
            ephemeral_peer_id: None,
            timestamp,
        };

        let cell = Cell::from_payload(
            circuit_id as u32,
            CellCommand::Create,
            &create_payload,
        )
        .map_err(|e| OnionError::InvalidFormat(format!("Cell creation failed: {e}")))?;

        let peer_id = LibP2PPeerId::from_bytes(first_hop)
            .map_err(|e| OnionError::RouteError(format!("Invalid first-hop peer id: {e}")))?;

        self.p2p_handle
            .send_onion_cell(peer_id, cell)
            .await
            .map_err(|e| OnionError::RouteError(format!("Failed to send CREATE cell: {e}")))?;

        let created_cell = self
            .cell_reception
            .wait_for_cell_timeout(
                circuit_id as u32,
                CellCommand::Created,
                self.wait_timeout,
            )
            .await
            .map_err(|e| {
                OnionError::RouteError(format!("Timed out waiting for CREATED: {e}"))
            })?;

        let created_payload: CreatedPayload = created_cell
            .decode_payload()
            .map_err(|e| OnionError::InvalidFormat(format!("Failed to decode CREATED: {e}")))?;

        let kem_ciphertext = Ciphertext::from_bytes(&created_payload.mlkem_ciphertext)
            .map_err(|_| OnionError::MLKEMError("Invalid KEM ciphertext".into()))?;

        let shared_secret = MlKem768::decapsulate(&secret_key, &kem_ciphertext)
            .map_err(|e| OnionError::MLKEMError(format!("Decapsulation failed: {e}")))?;

        derive_symmetric_key(shared_secret.as_bytes())
    }

    /// Extend the circuit by one hop (send EXTEND to the entry hop, await the
    /// RELAY response carrying EXTENDED).
    async fn extend_circuit(
        &self,
        circuit_id: u64,
        next_hop: &[u8],
        current_hop_keys: &[[u8; 32]],
    ) -> Result<[u8; 32], OnionError> {
        if current_hop_keys.is_empty() {
            return Err(OnionError::RouteError(
                "Cannot extend a circuit with no established hops".into(),
            ));
        }

        let (public_key, secret_key) = MlKem768::keygen()
            .map_err(|e| OnionError::MLKEMError(format!("Keygen failed: {e}")))?;

        let extend_payload = ExtendPayload {
            next_hop: next_hop.to_vec(),
            next_hop_addr: String::new(),
            mlkem_public_key: public_key.as_bytes().to_vec(),
            handshake_type: HandshakeType::MlKem768,
            ephemeral_peer_id: None,
        };

        let relay_payload = RelayPayload {
            relay_command: RelayCommand::Data,
            stream_id: 0,
            data: bincode::serialize(&extend_payload)
                .map_err(|e| OnionError::InvalidFormat(format!("Serialization failed: {e}")))?,
        };

        // Encrypt with only the established hop keys (outermost last).
        let mut data = bincode::serialize(&relay_payload)
            .map_err(|e| OnionError::EncryptionError(format!("Serialization failed: {e}")))?;
        for key in current_hop_keys.iter().rev() {
            data = encrypt_layer(key, &data)?;
        }

        // Prepend the 4-byte length prefix.
        let payload_len = data.len() as u32;
        let mut prefixed = payload_len.to_be_bytes().to_vec();
        prefixed.extend_from_slice(&data);

        let cell = Cell::new_u64(circuit_id, CellCommand::Relay, prefixed)
            .map_err(|e| OnionError::InvalidFormat(format!("Cell creation failed: {e}")))?;

        let entry_peer = self.entry_peer(circuit_id).await?;
        self.send_cell(&entry_peer, &cell).await?;

        let relay_cell = self
            .cell_reception
            .wait_for_cell_timeout(
                circuit_id as u32,
                CellCommand::Relay,
                self.wait_timeout,
            )
            .await
            .map_err(|e| OnionError::RouteError(format!("Timed out waiting for EXTENDED: {e}")))?;

        if relay_cell.payload.len() < 4 {
            return Err(OnionError::InvalidFormat(
                "RELAY cell payload too short for length prefix".into(),
            ));
        }
        let payload_len = u32::from_be_bytes([
            relay_cell.payload[0],
            relay_cell.payload[1],
            relay_cell.payload[2],
            relay_cell.payload[3],
        ]) as usize;
        if payload_len + 4 > relay_cell.payload.len() {
            return Err(OnionError::InvalidFormat(format!(
                "RELAY payload length {} exceeds available data {}",
                payload_len,
                relay_cell.payload.len() - 4
            )));
        }
        let encrypted_payload = &relay_cell.payload[4..4 + payload_len];

        // Decrypt with the established keys (outermost first).
        let mut data = encrypted_payload.to_vec();
        for key in current_hop_keys.iter() {
            data = decrypt_layer(key, &data)?;
        }

        let relay_payload: RelayPayload = bincode::deserialize(&data)
            .map_err(|e| OnionError::InvalidFormat(format!("Failed to decode relay payload: {e}")))?;

        let extended_payload: ExtendedPayload = bincode::deserialize(&relay_payload.data)
            .map_err(|e| OnionError::InvalidFormat(format!("Failed to decode EXTENDED: {e}")))?;

        let kem_ciphertext = Ciphertext::from_bytes(&extended_payload.mlkem_ciphertext)
            .map_err(|_| OnionError::MLKEMError("Invalid KEM ciphertext".into()))?;

        let shared_secret = MlKem768::decapsulate(&secret_key, &kem_ciphertext)
            .map_err(|e| OnionError::MLKEMError(format!("Decapsulation failed: {e}")))?;

        derive_symmetric_key(shared_secret.as_bytes())
    }

    /// Send a cell to a peer via the P2P handle.
    async fn send_cell(&self, peer_id: &LibP2PPeerId, cell: &Cell) -> Result<(), OnionError> {
        self.p2p_handle
            .send_onion_cell(*peer_id, (*cell).clone())
            .await
            .map_err(|e| OnionError::RouteError(format!("Failed to send cell: {e}")))?;
        Ok(())
    }

    /// The entry-hop peer id for the circuit, parsed from its stored hop ids.
    async fn entry_peer(&self, circuit_id: u64) -> Result<LibP2PPeerId, OnionError> {
        let manager = self.circuit_manager.lock().await;
        let circuit = manager
            .get_circuit(circuit_id)
            .ok_or_else(|| OnionError::RouteError("Circuit not found".into()))?;
        let first_hop = circuit
            .hops
            .first()
            .ok_or_else(|| OnionError::RouteError("Circuit has no hops".into()))?;
        LibP2PPeerId::from_bytes(first_hop)
            .map_err(|e| OnionError::RouteError(format!("Invalid entry peer id: {e}")))
    }

    /// Read the established hop keys for a circuit.
    async fn current_hop_keys(&self, circuit_id: u64) -> Vec<[u8; 32]> {
        let manager = self.circuit_manager.lock().await;
        manager
            .get_circuit(circuit_id)
            .map(|c| c.hop_keys.clone())
            .unwrap_or_default()
    }

    /// Store the hop keys for a circuit.
    async fn set_hop_keys(&self, circuit_id: u64, hop_keys: Vec<[u8; 32]>) {
        let mut manager = self.circuit_manager.lock().await;
        if let Some(circuit) = manager.get_circuit_mut(circuit_id) {
            circuit.hop_keys = hop_keys;
        }
    }

    /// Remove a circuit from the manager (failed build cleanup).
    async fn remove_circuit(&self, circuit_id: u64) {
        let mut manager = self.circuit_manager.lock().await;
        manager.remove_circuit(circuit_id);
    }
}

/// Encrypt data with one ChaCha20-Poly1305 layer.
pub(crate) fn encrypt_layer(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, OnionError> {
    let mut nonce_bytes = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|e| OnionError::RngError(e.to_string()))?;

    let unbound_key = UnboundKey::new(&CHACHA20_POLY1305, key)
        .map_err(|e| OnionError::EncryptionError(e.to_string()))?;
    let sealing_key = LessSafeKey::new(unbound_key);

    let mut result = nonce_bytes.to_vec();
    let mut encrypted_data = data.to_vec();
    sealing_key
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce_bytes), Aad::empty(), &mut encrypted_data)
        .map_err(|e| OnionError::EncryptionError(e.to_string()))?;
    result.extend_from_slice(&encrypted_data);
    Ok(result)
}

/// Decrypt one ChaCha20-Poly1305 layer (nonce is prepended).
pub(crate) fn decrypt_layer(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, OnionError> {
    if data.len() < 12 {
        return Err(OnionError::DecryptionError("Data too short for nonce".into()));
    }

    let nonce_bytes: [u8; 12] = data[..12]
        .try_into()
        .map_err(|_| OnionError::DecryptionError("Invalid nonce".into()))?;
    let mut encrypted_data = data[12..].to_vec();

    let unbound_key = UnboundKey::new(&CHACHA20_POLY1305, key)
        .map_err(|e| OnionError::DecryptionError(e.to_string()))?;
    let opening_key = LessSafeKey::new(unbound_key);

    let decrypted = opening_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::empty(),
            &mut encrypted_data,
        )
        .map_err(|e| OnionError::DecryptionError(format!("Layer decryption failed: {e}")))?;

    Ok(decrypted.to_vec())
}
