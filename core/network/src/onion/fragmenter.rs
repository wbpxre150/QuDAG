//! Message Fragmenter - Splits large messages into parallel-transmittable fragments
//!
//! This module implements Phase 3 of the parallel transmission protocol,
//! handling message fragmentation logic independent of network transmission.
//!
//! # Overview
//!
//! The fragmenter:
//! - Splits messages into optimally-sized fragments
//! - Generates unique message IDs
//! - Calculates checksums for integrity validation
//! - Creates transmission plans for parallel circuit distribution
//!
//! # Fragment Size Calculation
//!
//! Effective payload per fragment:
//! ```text
//! 2048 bytes  (CELL_SIZE)
//!   - 5 bytes  (cell header: circuit_id + command)
//!   - 4 bytes  (length prefix)
//!   -84 bytes  (3× ChaCha20-Poly1305 overhead, 28 bytes each)
//!   -20 bytes  (RelayPayload wrapper overhead)
//!   -50 bytes  (fragment metadata overhead)
//! --------
//! = 1885 bytes effective payload (FRAGMENT_PAYLOAD_SIZE)
//! ```

use crate::onion::{
    MessageId, OnionError, FRAGMENT_PAYLOAD_SIZE, MAX_FRAGMENTS_PER_MESSAGE, MAX_MESSAGE_SIZE,
    SINGLE_CELL_THRESHOLD,
};

use blake3;
use serde::{Deserialize, Serialize};

/// Fragment type for transmission plan
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FragmentType {
    /// Single cell message (no fragmentation)
    Single,
    /// First fragment of multi-fragment message
    Begin,
    /// Middle fragment
    Middle,
    /// Final fragment
    End,
}

/// Individual fragment ready for transmission
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fragment {
    /// Fragment type
    pub fragment_type: FragmentType,

    /// Sequence number (0 for Begin, total_fragments-1 for End)
    pub sequence: u16,

    /// Payload data
    pub data: Vec<u8>,

    /// Total fragments in message (for Begin and End)
    pub total_fragments: Option<u16>,

    /// Total message size (for Begin)
    pub total_size: Option<u32>,

    /// Message checksum (for End)
    pub checksum: Option<[u8; 32]>,
}

/// Fragment distribution plan
#[derive(Debug, Clone)]
pub struct FragmentPlan {
    /// Unique message identifier
    pub message_id: MessageId,

    /// Total fragments to send
    pub total_fragments: u16,

    /// Total message size
    pub total_size: u32,

    /// Individual fragments ready to send
    pub fragments: Vec<Fragment>,

    /// Message checksum for validation
    pub checksum: Option<[u8; 32]>,
}

/// Message fragmenter for splitting data into cells
pub struct MessageFragmenter {
    /// Maximum payload size per fragment
    max_fragment_size: usize,
}

impl MessageFragmenter {
    /// Create fragmenter with default settings
    pub fn new() -> Self {
        Self {
            max_fragment_size: FRAGMENT_PAYLOAD_SIZE,
        }
    }

    /// Create fragmenter with custom fragment size (for testing)
    pub fn with_fragment_size(max_fragment_size: usize) -> Self {
        Self { max_fragment_size }
    }

    /// Calculate number of fragments needed for message
    pub fn calculate_fragment_count(message_size: usize) -> u16 {
        if message_size <= SINGLE_CELL_THRESHOLD {
            1
        } else {
            let effective_size = FRAGMENT_PAYLOAD_SIZE;
            message_size.div_ceil(effective_size) as u16
        }
    }

    /// Fragment message into transmission plan
    pub fn fragment_message(&self, data: &[u8]) -> Result<FragmentPlan, OnionError> {
        // Validate message size
        if data.is_empty() {
            return Err(OnionError::InvalidPayload("Empty message".to_string()));
        }

        if data.len() > MAX_MESSAGE_SIZE {
            return Err(OnionError::MessageTooLarge {
                size: data.len(),
                max_size: MAX_MESSAGE_SIZE,
            });
        }

        let message_id = Self::generate_message_id();
        let total_size = data.len() as u32;

        // Single cell optimization
        if data.len() <= SINGLE_CELL_THRESHOLD {
            return Ok(FragmentPlan {
                message_id,
                total_fragments: 1,
                total_size,
                fragments: vec![Fragment {
                    fragment_type: FragmentType::Single,
                    sequence: 0,
                    data: data.to_vec(),
                    total_fragments: None,
                    total_size: None,
                    checksum: None,
                }],
                checksum: None,
            });
        }

        // Calculate fragmentation
        let fragment_count = Self::calculate_fragment_count(data.len());

        if fragment_count > MAX_FRAGMENTS_PER_MESSAGE {
            return Err(OnionError::TooManyFragments {
                count: fragment_count,
                max_count: MAX_FRAGMENTS_PER_MESSAGE,
            });
        }

        // Calculate checksum for entire message
        let checksum = Self::calculate_checksum(data);

        // Create fragments
        let mut fragments = Vec::with_capacity(fragment_count as usize);
        let mut offset = 0;

        for sequence in 0..fragment_count {
            let remaining = data.len() - offset;
            let chunk_size = remaining.min(self.max_fragment_size);
            let chunk_data = data[offset..offset + chunk_size].to_vec();

            let fragment = if sequence == 0 {
                // Begin fragment
                Fragment {
                    fragment_type: FragmentType::Begin,
                    sequence,
                    data: chunk_data,
                    total_fragments: Some(fragment_count),
                    total_size: Some(total_size),
                    checksum: None,
                }
            } else if sequence == fragment_count - 1 {
                // End fragment
                Fragment {
                    fragment_type: FragmentType::End,
                    sequence,
                    data: chunk_data,
                    total_fragments: Some(fragment_count),
                    total_size: None,
                    checksum: Some(checksum),
                }
            } else {
                // Middle fragment
                Fragment {
                    fragment_type: FragmentType::Middle,
                    sequence,
                    data: chunk_data,
                    total_fragments: None,
                    total_size: None,
                    checksum: None,
                }
            };

            fragments.push(fragment);
            offset += chunk_size;
        }

        Ok(FragmentPlan {
            message_id,
            total_fragments: fragment_count,
            total_size,
            fragments,
            checksum: Some(checksum),
        })
    }

    /// Generate unique message ID (UUID v4)
    fn generate_message_id() -> MessageId {
        MessageId::new()
    }

    /// Calculate BLAKE3 checksum of entire message
    fn calculate_checksum(data: &[u8]) -> [u8; 32] {
        *blake3::hash(data).as_bytes()
    }
}

impl Default for MessageFragmenter {
    fn default() -> Self {
        Self::new()
    }
}
