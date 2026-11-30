//! Minimal local exit node.
//!
//! The exit node is the terminal hop of an onion circuit: it receives the
//! fully decrypted plaintext of its circuit segment (one ChaCha20-Poly1305
//! layer already stripped by the relay handler) and hands the message to the
//! local application layer.
//!
//! Delivery is **local only** (this stage): there is no outbound dial-out to
//! arbitrary `.dark` addresses. Delivered messages are kept in a bounded
//! registry keyed by stream id ([`MAX_PENDING_MESSAGES`]) and are re-inserted
//! into the shared [`MessageReassembler`] before delivery, so fragmented
//! messages are reassembled before they surface.

use super::cells::{
    DataBeginPayload, DataEndPayload, DataFragmentPayload, DataSinglePayload, MAX_PENDING_MESSAGES,
    RelayCommand,
};
use super::fragmenter::FragmentType;
use super::reassembler::{InsertResult, MessageReassembler};
use super::OnionError;
use libp2p::PeerId as LibP2PPeerId;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime};
use tokio::sync::RwLock;

/// Number of messages retained at most in the local delivery registry.
pub const DEFAULT_MAX_PENDING_MESSAGES: usize = MAX_PENDING_MESSAGES;

/// A message delivered to the local application layer at the exit hop.
#[derive(Debug, Clone)]
pub struct DeliveredMessage {
    /// Stream the message arrived on (0 is reserved for circuit control).
    pub stream_id: u16,
    /// Complete, reassembled payload.
    pub payload: Vec<u8>,
    /// Circuit this message arrived on (wire circuit id).
    pub circuit_id: u32,
    /// Previous hop (the one that forwarded this message to us). The true
    /// sender is not knowable at the exit (onion routing anonymity).
    pub from_peer: LibP2PPeerId,
    /// Wall-clock time the message was delivered.
    pub received_at: SystemTime,
}

/// Bounded local delivery registry + fragment reassembly at the exit node.
pub struct ExitNode {
    /// Shared reassembler (fragments from any circuit).
    reassembler: Arc<MessageReassembler>,
    /// Bounded registry keyed by stream id.
    registry: Arc<RwLock<HashMap<u16, (DeliveredMessage, Instant)>>>,
    /// Maximum number of retained deliveries.
    max_pending: usize,
}

impl ExitNode {
    /// Create an exit node with the default bound.
    pub fn new() -> Self {
        Self::with_max_pending(DEFAULT_MAX_PENDING_MESSAGES)
    }

    /// Create an exit node with a custom bound.
    pub fn with_max_pending(max_pending: usize) -> Self {
        Self {
            reassembler: Arc::new(MessageReassembler::new()),
            registry: Arc::new(RwLock::new(HashMap::new())),
            max_pending: max_pending.max(1),
        }
    }

    /// The reassembler used to rebuild fragmented messages.
    pub fn reassembler(&self) -> Arc<MessageReassembler> {
        Arc::clone(&self.reassembler)
    }

    /// Handle one decoded relay payload arriving at the exit node.
    ///
    /// Returns `Ok(Some(payload))` when a message is fully delivered (the
    /// caller should surface it to the application layer), `Ok(None)` when a
    /// fragment is only buffered (or the cell was a circuit-control cell).
    pub async fn handle_relay_payload(
        &self,
        circuit_id: u32,
        stream_id: u16,
        from_peer: LibP2PPeerId,
        command: RelayCommand,
        data: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, OnionError> {
        match command {
            RelayCommand::DataSingle => {
                let payload: DataSinglePayload = bincode::deserialize(&data)
                    .map_err(|e| OnionError::InvalidFormat(format!("Failed to decode DataSingle: {e}")))?;
                let msg = self
                    .deliver(circuit_id, stream_id, from_peer, payload.data)
                    .await;
                Ok(Some(msg.payload))
            }
            RelayCommand::DataBegin => {
                let payload: DataBeginPayload = bincode::deserialize(&data)
                    .map_err(|e| OnionError::InvalidFormat(format!("Failed to decode DataBegin: {e}")))?;
                let result = self
                    .reassembler
                    .insert_fragment(
                        FragmentType::Begin,
                        payload.message_id,
                        payload.sequence,
                        payload.data,
                        circuit_id,
                        Some(payload.total_fragments),
                        Some(payload.total_size),
                        None,
                    )
                    .await
                    .map_err(|e| OnionError::RouteError(format!("Fragment insertion failed: {e}")))?;
                self.finish_insert_result(result, circuit_id, stream_id, from_peer)
                    .await
            }
            RelayCommand::DataFragment => {
                let payload: DataFragmentPayload = bincode::deserialize(&data)
                    .map_err(|e| OnionError::InvalidFormat(format!("Failed to decode DataFragment: {e}")))?;
                let result = self
                    .reassembler
                    .insert_fragment(
                        FragmentType::Middle,
                        payload.message_id,
                        payload.sequence,
                        payload.data,
                        circuit_id,
                        None,
                        None,
                        None,
                    )
                    .await
                    .map_err(|e| OnionError::RouteError(format!("Fragment insertion failed: {e}")))?;
                self.finish_insert_result(result, circuit_id, stream_id, from_peer)
                    .await
            }
            RelayCommand::DataEnd => {
                let payload: DataEndPayload = bincode::deserialize(&data)
                    .map_err(|e| OnionError::InvalidFormat(format!("Failed to decode DataEnd: {e}")))?;
                let result = self
                    .reassembler
                    .insert_fragment(
                        FragmentType::End,
                        payload.message_id,
                        payload.sequence,
                        payload.data,
                        circuit_id,
                        None,
                        None,
                        payload.checksum,
                    )
                    .await
                    .map_err(|e| OnionError::RouteError(format!("Fragment insertion failed: {e}")))?;
                self.finish_insert_result(result, circuit_id, stream_id, from_peer)
                    .await
            }
            // Stream-lifecycle and other commands are not delivered in this
            // stage; they are not fragments.
            _ => Ok(None),
        }
    }

    /// Map a fragment-insert result to a delivery, if the message completed.
    async fn finish_insert_result(
        &self,
        result: InsertResult,
        circuit_id: u32,
        stream_id: u16,
        from_peer: LibP2PPeerId,
    ) -> Result<Option<Vec<u8>>, OnionError> {
        match result {
            InsertResult::Complete { message_data, .. } => {
                let msg = self.deliver(circuit_id, stream_id, from_peer, message_data).await;
                Ok(Some(msg.payload))
            }
            InsertResult::Buffered { .. } | InsertResult::Duplicate => Ok(None),
            InsertResult::Error(e) => {
                Err(OnionError::RouteError(format!("Fragment error: {e}")))
            }
        }
    }

    /// Store a message in the bounded registry (evicting the oldest entry
    /// when full) and return it.
    async fn deliver(
        &self,
        circuit_id: u32,
        stream_id: u16,
        from_peer: LibP2PPeerId,
        payload: Vec<u8>,
    ) -> DeliveredMessage {
        let msg = DeliveredMessage {
            stream_id,
            payload,
            circuit_id,
            from_peer,
            received_at: SystemTime::now(),
        };

        let mut registry = self.registry.write().await;
        if registry.len() >= self.max_pending && !registry.contains_key(&stream_id) {
            // Evict the oldest entry to keep the registry bounded.
            let oldest_key = registry
                .iter()
                .min_by_key(|(_, (_, inserted_at))| *inserted_at)
                .map(|(key, _)| *key);
            if let Some(k) = oldest_key {
                registry.remove(&k);
            }
        }
        registry.insert(stream_id, (msg.clone(), Instant::now()));
        msg
    }

    /// Number of deliveries currently retained.
    pub async fn pending_count(&self) -> usize {
        self.registry.read().await.len()
    }

    /// Look up a delivered message by stream id.
    pub async fn get(&self, stream_id: u16) -> Option<DeliveredMessage> {
        self.registry.read().await.get(&stream_id).map(|(m, _)| m.clone())
    }

    /// Number of fragments currently pending in the reassembler.
    pub async fn pending_fragments(&self) -> usize {
        self.reassembler.pending_count().await
    }
}

impl Default for ExitNode {
    fn default() -> Self {
        Self::new()
    }
}
