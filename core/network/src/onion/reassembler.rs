//! Message Reassembler - Receiver-side reassembly with multi-circuit support
//!
//! This module implements Phase 4 of the parallel transmission protocol,
//! handling fragment collection and message reconstruction.
//!
//! # Overview
//!
//! The reassembler:
//! - Buffers fragments arriving from multiple circuits
//! - Handles out-of-order fragment arrival
//! - Validates checksums and sequence numbers
//! - Automatically cleans up expired fragments
//! - Circuit-agnostic design (fragments tracked by message_id + sequence)
//!
//! # Key Properties
//!
//! - **Out-of-order handling**: Fragments can arrive in any order
//! - **Multi-circuit support**: Fragments from same message can arrive via different circuits
//! - **Automatic timeout**: Incomplete messages cleaned up after timeout
//! - **Memory bounded**: Maximum number of pending messages enforced

use crate::onion::{FragmentType, MessageId, FRAGMENT_TIMEOUT_SECS, MAX_PENDING_MESSAGES};
use blake3;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

/// Configuration for message reassembler
#[derive(Debug, Clone)]
pub struct ReassemblerConfig {
    /// Fragment timeout in seconds
    pub fragment_timeout_secs: u64,

    /// Maximum concurrent pending messages
    pub max_pending_messages: usize,

    /// Maximum message size in bytes
    pub max_message_size: usize,
}

impl Default for ReassemblerConfig {
    fn default() -> Self {
        Self {
            fragment_timeout_secs: FRAGMENT_TIMEOUT_SECS,
            max_pending_messages: MAX_PENDING_MESSAGES,
            max_message_size: 1024 * 1024, // 1 MB
        }
    }
}

/// State of a message being reassembled
#[derive(Debug)]
pub struct ReassemblyState {
    /// Unique message identifier
    pub message_id: MessageId,

    /// Total fragments expected
    pub total_fragments: u16,

    /// Total message size (from DataBegin)
    pub total_size: u32,

    /// Bytes of fragment payload received so far for this message
    pub received_bytes: usize,

    /// Received fragments (sequence number → data)
    pub fragments: HashMap<u16, Vec<u8>>,

    /// Which circuits fragments arrived from (for debugging)
    pub circuit_sources: HashMap<u16, u32>,

    /// When first fragment received
    pub first_received: Instant,

    /// When last fragment received
    pub last_activity: Instant,

    /// Optional checksum from DataEnd
    pub checksum: Option<[u8; 32]>,

    /// Message priority (from DataBegin)
    pub priority: u8,
}

/// Result of fragment insertion
#[derive(Debug)]
pub enum InsertResult {
    /// Fragment buffered, waiting for more
    Buffered { received: u16, total: u16 },

    /// Message complete and ready
    Complete {
        message_data: Vec<u8>,
        message_id: MessageId,
    },

    /// Duplicate fragment (already received)
    Duplicate,

    /// Error occurred
    Error(ReassemblyError),
}

/// Reassembly errors
#[derive(Debug, Error)]
pub enum ReassemblyError {
    #[error("Message buffer full ({0} messages)")]
    BufferFull(usize),

    #[error("Message too large: {0} bytes")]
    MessageTooLarge(usize),

    #[error("Invalid sequence number: {0}")]
    InvalidSequence(u16),

    #[error("Fragment timeout: {0:?}")]
    Timeout(MessageId),

    #[error("Checksum mismatch")]
    ChecksumMismatch,

    #[error("Total fragments mismatch: expected {expected}, got {actual}")]
    FragmentCountMismatch { expected: u16, actual: u16 },

    #[error("Total size mismatch: expected {expected}, got {actual}")]
    TotalSizeMismatch { expected: usize, actual: usize },
}

/// Reassembly metrics
#[derive(Debug, Default, Clone)]
pub struct ReassemblyMetrics {
    /// Total messages reassembled
    pub messages_completed: u64,

    /// Total fragments received
    pub fragments_received: u64,

    /// Duplicate fragments received
    pub duplicates_received: u64,

    /// Messages timed out
    pub timeouts: u64,

    /// Current pending messages
    pub pending_count: usize,

    /// Average reassembly time (ms)
    pub avg_reassembly_time_ms: f64,
}

/// Message reassembler for collecting and reconstructing fragmented messages
pub struct MessageReassembler {
    /// Pending messages being reassembled
    pending_messages: Arc<RwLock<HashMap<MessageId, ReassemblyState>>>,

    /// Configuration
    config: ReassemblerConfig,

    /// Metrics tracking
    metrics: Arc<RwLock<ReassemblyMetrics>>,
}

impl MessageReassembler {
    /// Create a new message reassembler with default configuration
    pub fn new() -> Self {
        Self::with_config(ReassemblerConfig::default())
    }

    /// Create a new message reassembler with custom configuration
    pub fn with_config(config: ReassemblerConfig) -> Self {
        Self {
            pending_messages: Arc::new(RwLock::new(HashMap::new())),
            config,
            metrics: Arc::new(RwLock::new(ReassemblyMetrics::default())),
        }
    }

    /// Insert a received fragment
    ///
    /// # Arguments
    ///
    /// * `fragment_type` - Type of fragment (Single, Begin, Middle, End)
    /// * `message_id` - Unique message identifier
    /// * `sequence` - Fragment sequence number
    /// * `data` - Fragment payload data
    /// * `circuit_id` - Circuit this fragment arrived from
    /// * `total_fragments` - Total fragments (for Begin)
    /// * `total_size` - Total message size (for Begin)
    /// * `checksum` - Message checksum (for End)
    ///
    /// # Returns
    ///
    /// `InsertResult` indicating whether the message is buffered, complete, or duplicate
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_fragment(
        &self,
        fragment_type: FragmentType,
        message_id: MessageId,
        sequence: u16,
        data: Vec<u8>,
        circuit_id: u32,
        total_fragments: Option<u16>,
        total_size: Option<u32>,
        checksum: Option<[u8; 32]>,
    ) -> Result<InsertResult, ReassemblyError> {
        // Update metrics
        {
            let mut metrics = self.metrics.write().await;
            metrics.fragments_received += 1;
        }

        let mut pending = self.pending_messages.write().await;

        // Handle single-cell messages immediately
        if fragment_type == FragmentType::Single {
            debug!("Received single-cell message {:?}", message_id);
            return Ok(InsertResult::Complete {
                message_data: data,
                message_id,
            });
        }

        // Check buffer capacity
        if !pending.contains_key(&message_id) && pending.len() >= self.config.max_pending_messages {
            return Err(ReassemblyError::BufferFull(
                self.config.max_pending_messages,
            ));
        }

        // Get or create reassembly state
        let state = pending.entry(message_id).or_insert_with(|| {
            debug!("Starting reassembly for message {:?}", message_id);
            ReassemblyState {
                message_id,
                total_fragments: total_fragments.unwrap_or(0),
                total_size: total_size.unwrap_or(0),
                fragments: HashMap::new(),
                circuit_sources: HashMap::new(),
                first_received: Instant::now(),
                last_activity: Instant::now(),
                checksum: None,
                priority: 0,

                received_bytes: 0,
            }
        });

        // Update state based on fragment type
        match fragment_type {
            FragmentType::Begin => {
                // First fragment, initialize state
                if let Some(total_frags) = total_fragments {
                    state.total_fragments = total_frags;
                }
                if let Some(size) = total_size {
                    state.total_size = size;

                    // Validate size
                    if state.total_size as usize > self.config.max_message_size {
                        return Err(ReassemblyError::MessageTooLarge(state.total_size as usize));
                    }
                }
                debug!(
                    "Message {:?}: Begin fragment, expecting {} total fragments, {} bytes",
                    message_id, state.total_fragments, state.total_size
                );
            }

            FragmentType::End => {
                // Final fragment, store checksum
                state.checksum = checksum;
                debug!("Message {:?}: End fragment received", message_id);
            }

            FragmentType::Middle => {
                // Middle fragment, no special handling
                debug!(
                    "Message {:?}: Middle fragment {} received",
                    message_id, sequence
                );
            }

            FragmentType::Single => {
                // Already handled above
                unreachable!();
            }
        }

        // Check for duplicate
        if state.fragments.contains_key(&sequence) {
            let mut metrics = self.metrics.write().await;
            metrics.duplicates_received += 1;
            debug!(
                "Duplicate fragment for message {:?}, sequence {}",
                message_id, sequence
            );
            return Ok(InsertResult::Duplicate);
        }

        // Reject invalid sequence numbers once the Begin fragment has pinned
        // total_fragments, and enforce the running byte budget so a sender
        // cannot push unbounded distinct fragments into one message id.
        if state.total_fragments > 0 && sequence >= state.total_fragments {
            return Err(ReassemblyError::InvalidSequence(sequence));
        }
        let new_bytes = state.received_bytes + data.len();
        if new_bytes > self.config.max_message_size {
            return Err(ReassemblyError::MessageTooLarge(new_bytes));
        }
        if state.total_size > 0 && new_bytes > state.total_size as usize {
            return Err(ReassemblyError::TotalSizeMismatch {
                expected: state.total_size as usize,
                actual: new_bytes,
            });
        }

        // Store fragment
        state.fragments.insert(sequence, data);
        state.received_bytes = new_bytes;
        state.circuit_sources.insert(sequence, circuit_id);
        state.last_activity = Instant::now();

        debug!(
            "Message {:?}: Stored fragment {}, have {}/{} fragments",
            message_id,
            sequence,
            state.fragments.len(),
            state.total_fragments
        );

        // Check if message complete
        if state.total_fragments > 0 && state.fragments.len() as u16 == state.total_fragments {
            info!(
                "Message {:?} complete: all {} fragments received",
                message_id, state.total_fragments
            );

            // Reassemble the message
            let reassembly_start = state.first_received;
            let message_data = self.reassemble(state)?;

            // Update metrics
            {
                let mut metrics = self.metrics.write().await;
                metrics.messages_completed += 1;
                let reassembly_time_ms = reassembly_start.elapsed().as_millis() as f64;

                // Update average (simple moving average)
                if metrics.messages_completed == 1 {
                    metrics.avg_reassembly_time_ms = reassembly_time_ms;
                } else {
                    metrics.avg_reassembly_time_ms = (metrics.avg_reassembly_time_ms
                        * (metrics.messages_completed - 1) as f64
                        + reassembly_time_ms)
                        / metrics.messages_completed as f64;
                }
            }

            // Remove from pending
            pending.remove(&message_id);

            // Update pending count metric
            {
                let mut metrics = self.metrics.write().await;
                metrics.pending_count = pending.len();
            }

            return Ok(InsertResult::Complete {
                message_data,
                message_id,
            });
        }

        // Still waiting for more fragments
        Ok(InsertResult::Buffered {
            received: state.fragments.len() as u16,
            total: state.total_fragments,
        })
    }

    /// Reassemble message from fragments
    ///
    /// Validates sequence numbers, concatenates fragments, and verifies checksum
    fn reassemble(&self, state: &ReassemblyState) -> Result<Vec<u8>, ReassemblyError> {
        // 1. Validate fragment count
        if state.fragments.len() as u16 != state.total_fragments {
            return Err(ReassemblyError::FragmentCountMismatch {
                expected: state.total_fragments,
                actual: state.fragments.len() as u16,
            });
        }

        // 2. Sort fragments by sequence number
        let mut sequences: Vec<u16> = state.fragments.keys().copied().collect();
        sequences.sort_unstable();

        // 3. Validate sequence numbers are contiguous
        for (i, &seq) in sequences.iter().enumerate() {
            if seq != i as u16 {
                return Err(ReassemblyError::InvalidSequence(seq));
            }
        }

        // 4. Concatenate fragments in order
        let mut message_data = Vec::with_capacity(state.total_size as usize);
        for seq in sequences {
            message_data.extend_from_slice(&state.fragments[&seq]);
        }

        // 5. Validate total size
        if message_data.len() != state.total_size as usize {
            return Err(ReassemblyError::TotalSizeMismatch {
                expected: state.total_size as usize,
                actual: message_data.len(),
            });
        }

        // 6. Validate checksum if provided
        if let Some(expected_checksum) = state.checksum {
            let actual_checksum = blake3::hash(&message_data);
            if actual_checksum.as_bytes() != &expected_checksum {
                warn!(
                    "Checksum mismatch for message {:?}: expected {:?}, got {:?}",
                    state.message_id,
                    expected_checksum,
                    actual_checksum.as_bytes()
                );
                return Err(ReassemblyError::ChecksumMismatch);
            }
            debug!("Message {:?}: Checksum validated", state.message_id);
        }

        info!(
            "Message {:?} reassembled successfully: {} bytes from {} circuits",
            state.message_id,
            message_data.len(),
            state.circuit_sources.len()
        );

        Ok(message_data)
    }

    /// Start background task to cleanup expired messages
    ///
    /// Returns a JoinHandle that can be used to cancel the cleanup task
    pub fn start_cleanup_task(self: Arc<Self>) -> JoinHandle<()> {
        let timeout = Duration::from_secs(self.config.fragment_timeout_secs);

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));

            loop {
                interval.tick().await;

                let mut pending = self.pending_messages.write().await;
                let now = Instant::now();

                // Find expired messages
                let expired: Vec<MessageId> = pending
                    .iter()
                    .filter(|(_, state)| now.duration_since(state.last_activity) > timeout)
                    .map(|(id, _)| *id)
                    .collect();

                // Remove expired messages
                for id in expired {
                    warn!(
                        "Message {:?} timed out after {:?} (had {}/{} fragments)",
                        id,
                        timeout,
                        pending.get(&id).map(|s| s.fragments.len()).unwrap_or(0),
                        pending.get(&id).map(|s| s.total_fragments).unwrap_or(0)
                    );
                    pending.remove(&id);

                    // Update metrics
                    let mut metrics = self.metrics.write().await;
                    metrics.timeouts += 1;
                }

                // Update pending count metric
                let mut metrics = self.metrics.write().await;
                metrics.pending_count = pending.len();
            }
        })
    }

    /// Manually cleanup specific message
    pub async fn cleanup_message(&self, message_id: MessageId) {
        let mut pending = self.pending_messages.write().await;
        if pending.remove(&message_id).is_some() {
            debug!("Manually cleaned up message {:?}", message_id);

            // Update pending count metric
            let mut metrics = self.metrics.write().await;
            metrics.pending_count = pending.len();
        }
    }

    /// Get current pending message count
    pub async fn pending_count(&self) -> usize {
        self.pending_messages.read().await.len()
    }

    /// Get current metrics snapshot
    pub async fn get_metrics(&self) -> ReassemblyMetrics {
        self.metrics.read().await.clone()
    }

    /// Get circuit distribution for a message (for debugging/metrics)
    ///
    /// Returns a map of circuit_id → number of fragments received from that circuit
    pub async fn get_circuit_distribution(
        &self,
        message_id: MessageId,
    ) -> Option<HashMap<u32, usize>> {
        let pending = self.pending_messages.read().await;
        pending.get(&message_id).map(|state| {
            let mut distribution = HashMap::new();
            for circuit_id in state.circuit_sources.values() {
                *distribution.entry(*circuit_id).or_insert(0) += 1;
            }
            distribution
        })
    }

    /// Get information about a pending message
    pub async fn get_pending_message_info(
        &self,
        message_id: MessageId,
    ) -> Option<PendingMessageInfo> {
        let pending = self.pending_messages.read().await;
        pending.get(&message_id).map(|state| PendingMessageInfo {
            message_id: state.message_id,
            total_fragments: state.total_fragments,
            received_fragments: state.fragments.len() as u16,
            total_size: state.total_size,
            first_received: state.first_received,
            last_activity: state.last_activity,
            circuits_used: state.circuit_sources.len(),
        })
    }
}

impl Default for MessageReassembler {
    fn default() -> Self {
        Self::new()
    }
}

/// Information about a pending message being reassembled
#[derive(Debug, Clone)]
pub struct PendingMessageInfo {
    pub message_id: MessageId,
    pub total_fragments: u16,
    pub received_fragments: u16,
    pub total_size: u32,
    pub first_received: Instant,
    pub last_activity: Instant,
    pub circuits_used: usize,
}
