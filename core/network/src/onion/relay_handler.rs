//! Relay handler: per-circuit hop keys and CREATE/EXTEND/RELAY cell handling.
//!
//! Owns the per-circuit state of this node as a hop in an onion circuit:
//! - **CREATE** (entry or exit hop): encapsulate with the client's ML-KEM-768
//!   public key, derive the hop key exactly as the circuit builder does
//!   (`MlKem768` + ring-HKDF `derive_symmetric_key`), store the circuit, and
//!   answer with CREATED.
//! - **EXTEND** (circuit control, `stream_id == 0`): decoded from an EXTEND
//!   cell or a RELAY cell carrying circuit control; a CREATE is sent for the
//!   next hop, the CREATED is awaited via the shared `CellReceptionManager`,
//!   and the EXTENDED response is sent back to the previous hop. The
//!   `circuit_id_reverse_map` is kept so backward cells from the next hop can
//!   be routed back to the client.
//! - **RELAY** (forward): the cell is decrypted with the hop key and the
//!   remainder is forwarded to the next hop. At the exit hop (no next hop)
//!   the final layer is stripped and the plaintext is handed to the
//!   [`ExitNode`], which reassembles fragments and delivers locally.
//! - **RELAY** (backward): a cell from the next hop is wrapped with the hop
//!   key and forwarded back to the previous hop.

use super::cell_events::CellReceptionManager;
use super::cells::{
    Cell, CellCommand, CreatedPayload, CreatePayload, ExtendPayload, ExtendedPayload,
    HandshakeType, RelayCommand, RelayPayload,
};
use super::circuit_builder::{decrypt_layer, encrypt_layer};
use super::derive_symmetric_key;
use super::exit_node::ExitNode;
use super::OnionError;
use crate::p2p::{P2PEvent, P2PHandle};
use libp2p::PeerId as LibP2PPeerId;
use qudag_crypto::kem::PublicKey as MlKemPublicKey;
use qudag_crypto::ml_kem::MlKem768;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, error, info, warn};

/// Bounds the wait for the CREATED response after sending CREATE during an
/// EXTEND operation (the circuit builder uses the same bound).
const EXTEND_CREATED_TIMEOUT: Duration = Duration::from_secs(5);

/// Circuit state from this node's perspective.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayCircuitState {
    /// Circuit is active and relaying.
    Active,
    /// Circuit is being torn down.
    TearingDown,
    /// Circuit is closed.
    Closed,
}

/// Per-circuit state kept by the relay handler.
#[derive(Debug, Clone)]
pub struct RelayCircuit {
    /// Our wire circuit id (the id the previous hop uses).
    pub circuit_id: u32,
    /// Previous hop (toward the client).
    pub prev_hop: LibP2PPeerId,
    /// Next hop (toward the exit), if this node is not the exit.
    pub next_hop: Option<LibP2PPeerId>,
    /// Wire circuit id used on the next segment (toward the exit).
    pub next_hop_circuit_id: Option<u32>,
    /// Symmetric key for decrypting inbound traffic (prev_hop -> us).
    pub inbound_key: [u8; 32],
    /// Symmetric key for encrypting outbound traffic (us -> prev_hop).
    pub outbound_key: [u8; 32],
    /// Circuit state.
    pub state: RelayCircuitState,
    /// Creation timestamp.
    pub created_at: Instant,
    /// Last activity timestamp.
    pub last_activity: Instant,
}

/// Relay handler.
///
/// Cheap to clone (all state is shared); designed to be spawned per inbound
/// cell so the node event loop never blocks on handler work.
/// Resource bounds for the relay service. Every node relays, so these caps are
/// what stops a remote peer from exhausting memory or CPU through CREATE cells
/// (each CREATE costs one ML-KEM-768 encapsulation).
#[derive(Debug, Clone)]
pub struct RelayLimits {
    /// Maximum concurrently tracked circuits.
    pub max_circuits: usize,
    /// Maximum concurrently tracked circuits per previous hop.
    pub max_circuits_per_peer: usize,
    /// Maximum CREATE cells accepted per peer per minute.
    pub creates_per_minute_per_peer: u32,
    /// Circuits idle for longer than this are swept.
    pub max_idle: Duration,
    /// Circuits older than this are swept even if active.
    pub max_circuit_duration: Duration,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_circuits: 128,
            max_circuits_per_peer: 4,
            creates_per_minute_per_peer: 30,
            max_idle: Duration::from_secs(120),
            max_circuit_duration: Duration::from_secs(600),
        }
    }
}

#[derive(Clone)]
pub struct RelayHandler {
    /// P2P handle used to send cells.
    p2p_handle: P2PHandle,
    /// Active circuits keyed by our wire circuit id.
    circuits: Arc<RwLock<HashMap<u32, RelayCircuit>>>,
    /// Maps a next-segment wire circuit id back to our wire circuit id.
    circuit_id_reverse_map: Arc<RwLock<HashMap<u32, u32>>>,
    /// Shared cell reception manager (CREATED/EXTENDED acknowledgements).
    cell_reception: Arc<CellReceptionManager>,
    /// Local exit node (bounded delivery registry + reassembly).
    exit_node: Arc<RwLock<ExitNode>>,
    /// Channel to emit local delivery events.
    event_tx: mpsc::UnboundedSender<P2PEvent>,
    /// Our own peer id (self-send guard).
    local_peer_id: LibP2PPeerId,
    /// Bounded wait for each CREATED response during EXTEND.
    wait_timeout: Duration,
    /// Resource bounds (circuits, per-peer caps, CREATE rate).
    limits: RelayLimits,
    /// Rolling per-peer CREATE windows: (count, window_start).
    create_windows: Arc<RwLock<HashMap<LibP2PPeerId, (u32, Instant)>>>,
}

impl RelayHandler {
    /// Create a new handler.
    pub fn new(
        p2p_handle: P2PHandle,
        cell_reception: Arc<CellReceptionManager>,
        exit_node: ExitNode,
        event_tx: mpsc::UnboundedSender<P2PEvent>,
        local_peer_id: LibP2PPeerId,
        wait_timeout: Duration,
    ) -> Self {
        Self {
            p2p_handle,
            circuits: Arc::new(RwLock::new(HashMap::new())),
            circuit_id_reverse_map: Arc::new(RwLock::new(HashMap::new())),
            cell_reception,
            exit_node: Arc::new(RwLock::new(exit_node)),
            event_tx,
            local_peer_id,
            wait_timeout: wait_timeout.max(Duration::from_millis(1)),
            limits: RelayLimits::default(),
            create_windows: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Override the relay resource bounds.
    pub fn with_limits(mut self, limits: RelayLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sweep circuits that have been idle beyond `max_idle` or older than
    /// `max_circuit_duration` (even if active), plus any reverse-map entries
    /// pointing at them, and prune CREATE windows for peers with no recent
    /// activity. The CREATE-path call is the cheap, opportunistic one; a
    /// periodic background sweep (`start_sweep_task`) also runs, keeping the
    /// table bounded even on a quiet node with no CREATE traffic.
    pub async fn sweep_idle_circuits(&self) {
        let max_idle = self.limits.max_idle;
        let max_circuit_duration = self.limits.max_circuit_duration;
        let now = Instant::now();
        let mut stale: Vec<u32> = Vec::new();
        {
            let circuits = self.circuits.read().await;
            for (id, circuit) in circuits.iter() {
                if now.duration_since(circuit.last_activity) > max_idle
                    || now.duration_since(circuit.created_at) > max_circuit_duration
                {
                    stale.push(*id);
                }
            }
        }
        self.create_windows
            .write()
            .await
            .retain(|_, (_, window_start)| window_start.elapsed() <= Duration::from_secs(60));
        if stale.is_empty() {
            return;
        }
        {
            let mut circuits = self.circuits.write().await;
            for id in &stale {
                circuits.remove(id);
            }
        }
        let mut reverse = self.circuit_id_reverse_map.write().await;
        reverse.retain(|_, ours| !stale.contains(ours));
        debug!("Swept {} idle relay circuits", stale.len());
    }

    /// Spawn the background task that periodically sweeps idle circuits so
    /// the table stays bounded even on a quiet node with no CREATE traffic.
    /// The tick is a quarter of `max_idle` (floored at 10 ms) so idle
    /// circuits are reaped promptly without spinning. The caller owns the
    /// returned handle and must abort the task at shutdown.
    pub fn start_sweep_task(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        let tick = (self.limits.max_idle / 4).max(Duration::from_millis(10));
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick);
            loop {
                interval.tick().await;
                self.sweep_idle_circuits().await;
            }
        })
    }

    /// Enforce the CREATE admission bounds (rate, total, per-peer) for `peer_id`.
    async fn admit_create(&self, peer_id: LibP2PPeerId) -> Result<(), OnionError> {
        // Rolling one-minute window per peer.
        {
            let mut windows = self.create_windows.write().await;
            let entry = windows
                .entry(peer_id)
                .or_insert((0, Instant::now()));
            if entry.1.elapsed() > Duration::from_secs(60) {
                *entry = (0, Instant::now());
            }
            if entry.0 >= self.limits.creates_per_minute_per_peer {
                return Err(OnionError::ResourceLimit(format!(
                    "CREATE rate limit exceeded for peer {}",
                    peer_id
                )));
            }
            entry.0 += 1;
        }

        let circuits = self.circuits.read().await;
        if circuits.len() >= self.limits.max_circuits {
            return Err(OnionError::ResourceLimit(format!(
                "relay circuit table full ({} circuits)",
                circuits.len()
            )));
        }
        let per_peer = circuits.values().filter(|c| c.prev_hop == peer_id).count();
        if per_peer >= self.limits.max_circuits_per_peer {
            return Err(OnionError::ResourceLimit(format!(
                "per-peer circuit limit reached for {}",
                peer_id
            )));
        }
        Ok(())
    }

    /// Shared exit node (for inspection/tests).
    pub fn exit_node(&self) -> Arc<RwLock<ExitNode>> {
        Arc::clone(&self.exit_node)
    }

    /// Reverse map of next-segment wire id -> our wire id (read-only view).
    pub async fn circuit_id_reverse_map(&self) -> HashMap<u32, u32> {
        self.circuit_id_reverse_map.read().await.clone()
    }

    /// Number of circuits currently tracked.
    pub async fn circuit_count(&self) -> usize {
        self.circuits.read().await.len()
    }

    /// Last-activity timestamp for a tracked circuit.
    ///
    /// Test hook: exists for the periodic-sweep and EXTEND-receipt activity
    /// tests in `relay_service_tests.rs`.
    pub async fn circuit_last_activity(&self, circuit_id: u32) -> Option<Instant> {
        self.circuits.read().await.get(&circuit_id).map(|c| c.last_activity)
    }

    /// Dispatch an inbound cell by command.
    pub async fn handle_cell(&self, cell: Cell, peer_id: LibP2PPeerId) -> Result<(), OnionError> {
        // Metadata only: command + circuit id, never payload bytes. One cell
        // per fragment (~540 for a 1 MiB payload), so this stays at debug;
        // the per-circuit info! marker is logged on CREATE admission.
        debug!(
            "onion relay: forwarded cell cmd={:?} circuit={}",
            cell.command, cell.circuit_id
        );
        match cell.command {
            CellCommand::Create => self.handle_create_cell(cell, peer_id).await,
            CellCommand::Extend => self.handle_extend_cell(cell, peer_id).await,
            CellCommand::Relay => self.handle_relay_cell(cell, peer_id).await,
            _ => Ok(()),
        }
    }

    /// Handle an inbound CREATE cell (entry or exit hop).
    ///
    /// Encapsulates with the client's ML-KEM-768 public key, derives the hop
    /// key exactly as the circuit builder does (`derive_symmetric_key` over
    /// the shared secret), stores the circuit, and answers with CREATED.
    pub async fn handle_create_cell(&self, cell: Cell, peer_id: LibP2PPeerId) -> Result<(), OnionError> {
        // Admission control before the expensive ML-KEM encapsulation.
        self.sweep_idle_circuits().await;
        self.admit_create(peer_id).await?;

        let create_payload: CreatePayload = cell
            .decode_payload()
            .map_err(|e| OnionError::InvalidFormat(format!("Failed to decode CREATE payload: {e}")))?;

        if create_payload.handshake_type != HandshakeType::MlKem768 {
            return Err(OnionError::MLKEMError("Unsupported handshake type".into()));
        }

        let public_key = MlKemPublicKey::from_bytes(&create_payload.mlkem_public_key)
            .map_err(|e| OnionError::MLKEMError(format!("Invalid ML-KEM public key: {e}")))?;

        let (ciphertext, shared_secret) = MlKem768::encapsulate(&public_key)
            .map_err(|e| OnionError::MLKEMError(format!("Encapsulation failed: {e}")))?;

        // Derive the hop key exactly as the circuit builder does (same ring-HKDF).
        let key = derive_symmetric_key(shared_secret.as_bytes())?;

        {
            let mut circuits = self.circuits.write().await;
            // Re-check both caps under the same write lock as the insert:
            // admit_create is only an early gate, and concurrent CREATEs can
            // overshoot max_circuits between the two. A late rejection here
            // still consumed rate-window budget in admit_create (pre-existing
            // behavior), which is acceptable. A re-CREATE of an existing
            // circuit id (previously a refresh via `insert` overwrite) is now
            // rejected when the table or per-peer cap is exactly full;
            // deliberate.
            if circuits.len() >= self.limits.max_circuits {
                return Err(OnionError::ResourceLimit("circuit table full".into()));
            }
            if circuits.values().filter(|c| c.prev_hop == peer_id).count()
                >= self.limits.max_circuits_per_peer
            {
                return Err(OnionError::ResourceLimit("per-peer circuit cap".into()));
            }
            circuits.insert(
                cell.circuit_id,
                RelayCircuit {
                    circuit_id: cell.circuit_id,
                    prev_hop: peer_id,
                    next_hop: None,
                    next_hop_circuit_id: None,
                    inbound_key: key,
                    outbound_key: key,
                    state: RelayCircuitState::Active,
                    created_at: Instant::now(),
                    last_activity: Instant::now(),
                },
            );
        }

        // One info! per accepted circuit (the per-cell forwarding log is
        // debug-level), so 'onion relay' appears once per circuit at default
        // log level without ever touching payload bytes.
        info!("onion relay: circuit {} accepted from {}", cell.circuit_id, peer_id);

        let created_payload = CreatedPayload {
            mlkem_ciphertext: ciphertext.as_bytes().to_vec(),
            handshake_data: vec![],
        };

        let created_cell = Cell::from_payload(
            cell.circuit_id,
            CellCommand::Created,
            &created_payload,
        )
        .map_err(|e| OnionError::InvalidFormat(format!("Failed to create CREATED cell: {e}")))?;

        self.send_cell(&peer_id, &created_cell).await
    }

    /// Handle an inbound EXTEND cell (direct EXTEND command).
    ///
    /// The payload is a plain [`ExtendPayload`] (no encryption).
    pub async fn handle_extend_cell(&self, cell: Cell, peer_id: LibP2PPeerId) -> Result<(), OnionError> {
        let extend_payload: ExtendPayload = cell
            .decode_payload()
            .map_err(|e| OnionError::InvalidFormat(format!("Failed to decode EXTEND payload: {e}")))?;
        self.extend_circuit(cell.circuit_id, peer_id, extend_payload).await
    }

    /// Shared EXTEND processing: send CREATE for the next hop, await the
    /// CREATED via the shared `CellReceptionManager`, store the extension,
    /// and answer with an EXTENDED RELAY cell.
    async fn extend_circuit(
        &self,
        circuit_id: u32,
        peer_id: LibP2PPeerId,
        extend_payload: ExtendPayload,
    ) -> Result<(), OnionError> {
        // Snapshot our circuit state.
        let (prev_hop, outbound_key) = {
            let circuits = self.circuits.read().await;
            match circuits.get(&circuit_id) {
                Some(c) => {
                    if c.prev_hop != peer_id {
                        warn!(
                            "EXTEND cell from unauthorized peer {:?} (expected {:?})",
                            peer_id, c.prev_hop
                        );
                        return Err(OnionError::RouteError("Unauthorized EXTEND request".into()));
                    }
                    if c.next_hop.is_some() {
                        return Err(OnionError::RouteError("Circuit already extended".into()));
                    }
                    (c.prev_hop, c.outbound_key)
                }
                None => return Err(OnionError::RouteError("Circuit not found".into())),
            }
        };

        // Refresh activity at receipt so a circuit mid-EXTEND is not swept
        // as idle during the up-to-5 s CREATED wait.
        self.touch_last_activity(circuit_id).await;

        // Parse the next hop.
        let next_hop_peer = LibP2PPeerId::from_bytes(&extend_payload.next_hop)
            .map_err(|e| OnionError::RouteError(format!("Invalid next hop peer id: {e}")))?;

        if next_hop_peer == self.local_peer_id {
            return Err(OnionError::RouteError("EXTEND to self not allowed".into()));
        }
        if next_hop_peer == peer_id {
            return Err(OnionError::RouteError("EXTEND back to sender not allowed".into()));
        }

        // Generate the next-segment wire circuit id.
        let next_segment_circuit_id = self.generate_circuit_id().await;

        // Send CREATE to the next hop.
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| OnionError::RouteError("system clock error".into()))?
            .as_secs();
        let create_payload = CreatePayload {
            mlkem_public_key: extend_payload.mlkem_public_key,
            handshake_type: extend_payload.handshake_type,
            ephemeral_peer_id: extend_payload.ephemeral_peer_id,
            timestamp,
        };
        let create_cell = Cell::from_payload(
            next_segment_circuit_id,
            CellCommand::Create,
            &create_payload,
        )
        .map_err(|e| OnionError::InvalidFormat(format!("Failed to create EXTEND CREATE cell: {e}")))?;
        self.send_cell(&next_hop_peer, &create_cell).await?;

        // Await the CREATED response via the shared cell reception manager.
        let created_cell = self
            .cell_reception
            .wait_for_cell_timeout(
                next_segment_circuit_id,
                CellCommand::Created,
                self.wait_timeout.max(EXTEND_CREATED_TIMEOUT),
            )
            .await
            .map_err(|e| OnionError::RouteError(format!("Timed out waiting for CREATED: {e}")))?;

        let created_payload: CreatedPayload = created_cell
            .decode_payload()
            .map_err(|e| OnionError::InvalidFormat(format!("Failed to decode CREATED: {e}")))?;

        // Keep the next segment's id and reverse map for the backward path.
        let circuit_still_present = {
            let mut circuits = self.circuits.write().await;
            match circuits.get_mut(&circuit_id) {
                Some(c) => {
                    c.next_hop = Some(next_hop_peer);
                    c.next_hop_circuit_id = Some(next_segment_circuit_id);
                    c.last_activity = Instant::now();
                    true
                }
                None => {
                    // The circuit was swept while the CREATED was in
                    // flight; skip the reverse-map insert rather than
                    // leave a dangling entry.
                    warn!(
                        "EXTEND for swept circuit {} skipped reverse-map insert",
                        circuit_id
                    );
                    false
                }
            }
        };
        if circuit_still_present {
            let mut reverse = self.circuit_id_reverse_map.write().await;
            reverse.insert(next_segment_circuit_id, circuit_id);
        }

        // EXTENDED response to the previous hop, wrapped in a RELAY cell.
        let extended_payload = ExtendedPayload {
            mlkem_ciphertext: created_payload.mlkem_ciphertext,
            handshake_data: created_payload.handshake_data,
        };
        let relay_payload = RelayPayload {
            relay_command: RelayCommand::Data,
            stream_id: 0, // circuit control
            data: bincode::serialize(&extended_payload)
                .map_err(|e| OnionError::InvalidFormat(format!("Serialization failed: {e}")))?,
        };
        let relay_data = bincode::serialize(&relay_payload)
            .map_err(|e| OnionError::InvalidFormat(format!("Serialization failed: {e}")))?;

        let encrypted = encrypt_layer(&outbound_key, &relay_data)?;

        let payload_len = encrypted.len() as u32;
        let mut prefixed = payload_len.to_be_bytes().to_vec();
        prefixed.extend_from_slice(&encrypted);

        let relay_cell = Cell::new(circuit_id, CellCommand::Relay, prefixed)
            .map_err(|e| OnionError::InvalidFormat(format!("Failed to create EXTENDED RELAY cell: {e}")))?;

        self.send_cell(&prev_hop, &relay_cell).await
    }

    /// Generate a non-colliding next-segment wire circuit id.
    async fn generate_circuit_id(&self) -> u32 {
        use rand::Rng;
        loop {
            let id: u32 = rand::thread_rng().gen();
            let circuits = self.circuits.read().await;
            if !circuits.contains_key(&id) {
                let reverse = self.circuit_id_reverse_map.read().await;
                if !reverse.contains_key(&id) {
                    return id;
                }
            }
        }
    }

    /// Handle an inbound RELAY cell.
    pub async fn handle_relay_cell(&self, cell: Cell, peer_id: LibP2PPeerId) -> Result<(), OnionError> {
        // Direct lookup first, then reverse map (next-hop segment ids).
        let (our_circuit_id, prev_hop, next_hop, next_hop_circuit_id, inbound_key, outbound_key, state) = {
            let circuits = self.circuits.read().await;
            if let Some(c) = circuits.get(&cell.circuit_id) {
                (
                    c.circuit_id,
                    c.prev_hop,
                    c.next_hop,
                    c.next_hop_circuit_id,
                    c.inbound_key,
                    c.outbound_key,
                    c.state,
                )
            } else {
                let reverse = self.circuit_id_reverse_map.read().await;
                let mapped = reverse.get(&cell.circuit_id).copied();
                match mapped {
                    Some(our_id) => match circuits.get(&our_id) {
                        Some(c) => (
                            c.circuit_id,
                            c.prev_hop,
                            c.next_hop,
                            c.next_hop_circuit_id,
                            c.inbound_key,
                            c.outbound_key,
                            c.state,
                        ),
                        None => {
                            debug!("RELAY cell for reverse-mapped circuit {} not found", our_id);
                            return Ok(());
                        }
                    },
                    None => {
                        debug!("RELAY cell for unknown circuit {}", cell.circuit_id);
                        return Ok(());
                    }
                }
            }
        };

        if state != RelayCircuitState::Active {
            return Err(OnionError::RouteError("Circuit not active".into()));
        }

        if peer_id == prev_hop {
            // FORWARD direction (client -> exit).
            let encrypted_payload = strip_length_prefix(&cell.payload)?;
            let decrypted = decrypt_layer(&inbound_key, encrypted_payload)?;

            if let Some(next_peer) = next_hop {
                // Relay: strip one layer and forward the remainder.
                let next_segment_id = next_hop_circuit_id.unwrap_or(our_circuit_id);
                let payload_len = decrypted.len() as u32;
                let mut prefixed = payload_len.to_be_bytes().to_vec();
                prefixed.extend_from_slice(&decrypted);

                let forwarded = Cell::new(next_segment_id, CellCommand::Relay, prefixed)
                    .map_err(|e| OnionError::InvalidFormat(format!("Failed to create RELAY cell: {e}")))?;
                let result = self.send_cell(&next_peer, &forwarded).await;
                self.touch_last_activity(our_circuit_id).await;
                return result;
            }

            // EXIT hop: no next hop. Hand the plaintext to the exit path.
            let relay_payload: RelayPayload = bincode::deserialize(&decrypted)
                .map_err(|e| OnionError::InvalidFormat(format!("Failed to decode relay payload: {e}")))?;

            if relay_payload.stream_id == 0 {
                // Circuit control: EXTEND.
                let extend_payload: ExtendPayload = bincode::deserialize(&relay_payload.data)
                    .map_err(|e| OnionError::InvalidFormat(format!("Failed to decode ExtendPayload: {e}")))?;
                return self.extend_circuit(cell.circuit_id, peer_id, extend_payload).await;
            }

            let payload = {
                let exit = self.exit_node.read().await;
                exit.handle_relay_payload(
                    cell.circuit_id,
                    relay_payload.stream_id,
                    peer_id,
                    relay_payload.relay_command,
                    relay_payload.data,
                )
                .await?
            };

            if let Some(payload) = payload {
                if self
                    .event_tx
                    .send(P2PEvent::OnionMessageDelivered {
                        peer_id,
                        payload: payload.clone(),
                    })
                    .is_ok()
                {
                    debug!("Delivered {} bytes on circuit {}", payload.len(), cell.circuit_id);
                }
            }

            self.touch_last_activity(our_circuit_id).await;

            return Ok(());
        }

        if next_hop == Some(peer_id) {
            // BACKWARD direction (exit -> client). Wrap and forward.
            let incoming = strip_length_prefix(&cell.payload)?;
            let encrypted = encrypt_layer(&outbound_key, incoming)?;

            let payload_len = encrypted.len() as u32;
            let mut prefixed = payload_len.to_be_bytes().to_vec();
            prefixed.extend_from_slice(&encrypted);

            let forwarded = Cell::new(our_circuit_id, CellCommand::Relay, prefixed)
                .map_err(|e| OnionError::InvalidFormat(format!("Failed to create RELAY cell: {e}")))?;

            let result = self.send_cell(&prev_hop, &forwarded).await;
            self.touch_last_activity(our_circuit_id).await;
            return result;
        }

        warn!(
            "RELAY cell from unauthorized peer {:?} (expected {:?} or {:?})",
            peer_id, prev_hop, next_hop
        );
        Ok(())
    }

    /// Touch last-activity timestamp.
    async fn touch_last_activity(&self, circuit_id: u32) {
        let mut circuits = self.circuits.write().await;
        if let Some(c) = circuits.get_mut(&circuit_id) {
            c.last_activity = Instant::now();
        }
    }

    /// Send a cell to a peer (guarding against self-sends).
    pub async fn send_cell(&self, peer_id: &LibP2PPeerId, cell: &Cell) -> Result<(), OnionError> {
        if *peer_id == self.local_peer_id {
            error!(
                "Attempted to send {:?} cell to self (circuit {})",
                cell.command, cell.circuit_id
            );
            return Err(OnionError::RouteError("Cannot send cell to self".into()));
        }
        self.p2p_handle
            .send_onion_cell(*peer_id, cell.clone())
            .await
            .map_err(|e| OnionError::RouteError(format!("Failed to send cell: {e}")))?;
        debug!(
            "Sent {:?} cell (circuit {}) to {:?} ({} bytes)",
            cell.command,
            cell.circuit_id,
            peer_id,
            cell.payload.len()
        );
        Ok(())
    }
}

/// Strip the 4-byte length prefix from a RELAY cell payload.
fn strip_length_prefix(payload: &[u8]) -> Result<&[u8], OnionError> {
    if payload.len() < 4 {
        return Err(OnionError::InvalidFormat(
            "RELAY cell payload too short for length prefix".into(),
        ));
    }
    let payload_len = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    if payload_len + 4 > payload.len() {
        return Err(OnionError::InvalidFormat(format!(
            "RELAY payload length {} exceeds available data {}",
            payload_len,
            payload.len() - 4
        )));
    }
    Ok(&payload[4..4 + payload_len])
}
