//! Onion routing cell protocol
//!
//! Implements a Tor-like cell protocol for circuit building and data relay.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

/// Post-quantum cell size (bytes) - increased to 2048 for parallel transmission
/// This size balances efficiency with traffic analysis resistance.
/// Previous size was 1536 bytes (increased from 514 to accommodate ML-KEM-768).
pub const CELL_SIZE: usize = 2048;

/// Cell header size (circuit_id + command)
pub const CELL_HEADER_SIZE: usize = 5; // 4 bytes circuit_id + 1 byte command

/// Maximum payload size (2048 - 5 = 2043 bytes)
pub const CELL_PAYLOAD_SIZE: usize = CELL_SIZE - CELL_HEADER_SIZE;

/// Cell processing errors
#[derive(Debug, Error)]
pub enum CellError {
    #[error("Invalid cell format: {0}")]
    InvalidFormat(String),

    #[error("Cell too large: {0} bytes")]
    TooLarge(usize),

    #[error("Invalid command: {0}")]
    InvalidCommand(u8),

    #[error("Circuit id {0} exceeds u32::MAX")]
    CircuitIdTooLarge(u64),

    #[error("Serialization error: {0}")]
    SerializationError(String),
}

/// Cell command types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CellCommand {
    /// Padding cell (ignored)
    Padding = 0,
    /// Create a circuit (first hop)
    Create = 1,
    /// Circuit created (response to CREATE)
    Created = 2,
    /// Relay cell (encrypted payload)
    Relay = 3,
    /// Destroy circuit
    Destroy = 4,
    /// Error response (unencrypted error report)
    Error = 5,
    /// Extend circuit (add hop)
    Extend = 6,
    /// Circuit extended (response to EXTEND)
    Extended = 7,
}

impl CellCommand {
    pub fn from_u8(value: u8) -> Result<Self, CellError> {
        match value {
            0 => Ok(CellCommand::Padding),
            1 => Ok(CellCommand::Create),
            2 => Ok(CellCommand::Created),
            3 => Ok(CellCommand::Relay),
            4 => Ok(CellCommand::Destroy),
            5 => Ok(CellCommand::Error),
            6 => Ok(CellCommand::Extend),
            7 => Ok(CellCommand::Extended),
            _ => Err(CellError::InvalidCommand(value)),
        }
    }
}

/// Circuit cell
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cell {
    /// Circuit ID (4 bytes)
    pub circuit_id: u32,
    /// Cell command
    pub command: CellCommand,
    /// Cell payload (up to CELL_PAYLOAD_SIZE bytes)
    pub payload: Vec<u8>,
}

impl Cell {
    /// Create a new cell
    pub fn new(circuit_id: u32, command: CellCommand, payload: Vec<u8>) -> Result<Self, CellError> {
        if payload.len() > CELL_PAYLOAD_SIZE {
            return Err(CellError::TooLarge(payload.len()));
        }

        Ok(Self {
            circuit_id,
            command,
            payload,
        })
    }

    /// Convert a v2 u64 circuit id to the wire u32 circuit id.
    /// Returns an error if the id exceeds u32::MAX.
    pub fn new_u64(circuit_id: u64, command: CellCommand, payload: Vec<u8>) -> Result<Self, CellError> {
        let id = u32::try_from(circuit_id)
            .map_err(|_| CellError::CircuitIdTooLarge(circuit_id))?;
        Self::new(id, command, payload)
    }

    /// The circuit id as u64 (for interop with v2's u64-circuit-based CircuitManager).
    pub fn circuit_id_u64(&self) -> u64 {
        self.circuit_id as u64
    }

    /// Encode cell to bytes (fixed CELL_SIZE)
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(CELL_SIZE);

        // Circuit ID (4 bytes, big-endian)
        bytes.extend_from_slice(&self.circuit_id.to_be_bytes());

        // Command (1 byte)
        bytes.push(self.command as u8);

        // Payload
        bytes.extend_from_slice(&self.payload);

        // Pad to CELL_SIZE
        bytes.resize(CELL_SIZE, 0);

        bytes
    }

    /// Decode cell from bytes
    pub fn decode(bytes: &[u8]) -> Result<Self, CellError> {
        if bytes.len() != CELL_SIZE {
            return Err(CellError::InvalidFormat(format!(
                "Expected {} bytes, got {}",
                CELL_SIZE,
                bytes.len()
            )));
        }

        // Parse circuit ID
        let circuit_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);

        // Parse command
        let command = CellCommand::from_u8(bytes[4])?;

        // Extract payload (rest of the cell, excluding padding)
        let payload = bytes[CELL_HEADER_SIZE..].to_vec();

        Ok(Self {
            circuit_id,
            command,
            payload,
        })
    }

    /// Get payload as a specific type
    pub fn decode_payload<T: for<'de> Deserialize<'de>>(&self) -> Result<T, CellError> {
        // Check minimum size for length prefix
        if self.payload.len() < 4 {
            return Err(CellError::InvalidFormat(
                "Payload too short for length prefix".into(),
            ));
        }

        // Read length prefix (first 4 bytes, big-endian)
        let payload_len = u32::from_be_bytes([
            self.payload[0],
            self.payload[1],
            self.payload[2],
            self.payload[3],
        ]) as usize;

        // Validate length
        if payload_len + 4 > self.payload.len() {
            return Err(CellError::InvalidFormat(format!(
                "Payload length {} exceeds available data {}",
                payload_len,
                self.payload.len() - 4
            )));
        }

        // Extract actual payload data (skip 4-byte prefix)
        let payload_data = &self.payload[4..4 + payload_len];

        bincode::deserialize(payload_data)
            .map_err(|e| CellError::SerializationError(format!("Failed to deserialize: {}", e)))
    }

    /// Create cell from typed payload
    pub fn from_payload<T: Serialize>(
        circuit_id: u32,
        command: CellCommand,
        payload: &T,
    ) -> Result<Self, CellError> {
        let payload_bytes = bincode::serialize(payload)
            .map_err(|e| CellError::SerializationError(format!("Failed to serialize: {}", e)))?;

        // Check if payload + 4-byte prefix fits in cell
        if payload_bytes.len() + 4 > CELL_PAYLOAD_SIZE {
            return Err(CellError::TooLarge(payload_bytes.len() + 4));
        }

        // Encode length as 4-byte big-endian prefix
        let mut prefixed_payload = Vec::with_capacity(payload_bytes.len() + 4);
        prefixed_payload.extend_from_slice(&(payload_bytes.len() as u32).to_be_bytes());
        prefixed_payload.extend_from_slice(&payload_bytes);

        Self::new(circuit_id, command, prefixed_payload)
    }
}

/// CREATE cell payload (first hop handshake)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePayload {
    /// ML-KEM public key (1184 bytes for ML-KEM-768)
    pub mlkem_public_key: Vec<u8>,
    /// Handshake type
    pub handshake_type: HandshakeType,
    /// EPHEMERAL peer ID for privacy (application-layer identity)
    /// Relay nodes see this instead of transport peer ID
    /// None for relay nodes (they use stable identities)
    pub ephemeral_peer_id: Option<Vec<u8>>,
    /// Timestamp for replay protection
    pub timestamp: u64,
}

/// CREATED cell payload (response to CREATE)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedPayload {
    /// ML-KEM ciphertext (encapsulated shared secret)
    pub mlkem_ciphertext: Vec<u8>,
    /// Handshake data (KDF output, nonce, etc.)
    pub handshake_data: Vec<u8>,
}

/// EXTEND cell payload (extend circuit by one hop)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtendPayload {
    /// Next hop node ID or address
    pub next_hop: Vec<u8>,
    /// Next hop multiaddr for dialing
    pub next_hop_addr: String,
    /// ML-KEM public key for next hop
    pub mlkem_public_key: Vec<u8>,
    /// Handshake type
    pub handshake_type: HandshakeType,
    /// EPHEMERAL peer ID for next hop (application-layer)
    pub ephemeral_peer_id: Option<Vec<u8>>,
}

/// EXTENDED cell payload (response to EXTEND)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtendedPayload {
    /// ML-KEM ciphertext from next hop
    pub mlkem_ciphertext: Vec<u8>,
    /// Handshake data from next hop
    pub handshake_data: Vec<u8>,
}

/// RELAY cell payload (encrypted)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayPayload {
    /// Relay command
    pub relay_command: RelayCommand,
    /// Stream ID (for multiplexing)
    pub stream_id: u16,
    /// Relay data
    pub data: Vec<u8>,
}

/// Relay commands
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum RelayCommand {
    /// Begin stream (request to open stream)
    Begin = 1,
    /// Data in stream
    Data = 2,
    /// End stream (close stream)
    End = 3,
    /// Connected (response to BEGIN)
    Connected = 4,
    /// Stream acknowledgment for flow control
    Sendme = 5,
    /// Error in relay operation
    RelayError = 6,
    /// Single-cell message (optimization for small messages)
    DataSingle = 7,
    /// First fragment of multi-fragment message
    DataBegin = 8,
    /// Middle fragment of multi-fragment message
    DataFragment = 9,
    /// Final fragment of multi-fragment message
    DataEnd = 10,
}

impl RelayCommand {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(RelayCommand::Begin),
            2 => Some(RelayCommand::Data),
            3 => Some(RelayCommand::End),
            4 => Some(RelayCommand::Connected),
            5 => Some(RelayCommand::Sendme),
            6 => Some(RelayCommand::RelayError),
            7 => Some(RelayCommand::DataSingle),
            8 => Some(RelayCommand::DataBegin),
            9 => Some(RelayCommand::DataFragment),
            10 => Some(RelayCommand::DataEnd),
            _ => None,
        }
    }
}

/// BEGIN relay payload (open stream)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeginPayload {
    /// Target address (hostname:port or IP:port)
    pub target_address: String,
    /// Stream flags
    pub flags: StreamFlags,
}

/// CONNECTED relay payload (stream opened)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectedPayload {
    /// Actual connected address (may differ from requested)
    pub connected_address: String,
    /// Connection timestamp
    pub timestamp: u64,
}

/// END relay payload (close stream)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndPayload {
    /// Reason for closing
    pub reason: EndReason,
    /// Optional error message
    pub error_message: Option<String>,
}

/// Stream flags
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StreamFlags {
    /// Use IPv4
    pub ipv4: bool,
    /// Use IPv6
    pub ipv6: bool,
    /// Don't resolve DNS (IP address provided)
    pub no_dns: bool,
}

/// Reason for ending stream
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum EndReason {
    /// Normal stream closure
    Done = 0,
    /// Connection refused
    ConnectionRefused = 1,
    /// Connection timeout
    Timeout = 2,
    /// Target unreachable
    Unreachable = 3,
    /// Protocol error
    ProtocolError = 4,
    /// Internal error
    InternalError = 5,
    /// Resource exhausted
    ResourceExhausted = 6,
    /// Connection reset
    ConnectionReset = 7,
    /// Delivery failed (exit node specific)
    DeliveryFailed = 8,
}

/// Handshake type
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum HandshakeType {
    /// ML-KEM-768 key exchange
    MlKem768,
}

/// DESTROY cell payload (teardown circuit)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestroyPayload {
    /// Reason for destruction
    pub reason: DestroyReason,
    /// Optional error message
    pub error_message: Option<String>,
}

/// Reason for circuit destruction
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum DestroyReason {
    /// Normal circuit closure
    Normal = 0,
    /// Protocol violation detected
    ProtocolViolation = 1,
    /// Circuit timeout
    Timeout = 2,
    /// Resource exhaustion
    ResourceExhausted = 3,
    /// Internal error
    InternalError = 4,
    /// Requested by client
    ClientRequest = 5,
    /// Hop became unreachable
    HopUnreachable = 6,
}

impl DestroyReason {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(DestroyReason::Normal),
            1 => Some(DestroyReason::ProtocolViolation),
            2 => Some(DestroyReason::Timeout),
            3 => Some(DestroyReason::ResourceExhausted),
            4 => Some(DestroyReason::InternalError),
            5 => Some(DestroyReason::ClientRequest),
            6 => Some(DestroyReason::HopUnreachable),
            _ => None,
        }
    }
}

/// ERROR cell payload
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorPayload {
    /// Error code
    pub error_code: ErrorCode,
    /// Error message
    pub message: String,
    /// Context information
    pub context: ErrorContext,
    /// Timestamp when error occurred
    pub timestamp: u64,
    /// Optional suggested recovery action
    pub recovery_action: Option<RecoveryAction>,
}

/// Error codes for circuit operations
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u16)]
pub enum ErrorCode {
    // Circuit building errors (1xx)
    /// Circuit building failed
    CircuitBuildFailed = 100,
    /// Circuit extension failed
    ExtensionFailed = 101,
    /// ML-KEM handshake failed
    HandshakeFailed = 102,
    /// Node unreachable
    NodeUnreachable = 103,
    /// Invalid circuit ID
    InvalidCircuitId = 104,

    // Stream errors (2xx)
    /// Stream creation failed
    StreamCreationFailed = 200,
    /// Stream connection failed
    StreamConnectionFailed = 201,
    /// Target unreachable
    TargetUnreachable = 202,
    /// DNS resolution failed
    DnsResolutionFailed = 203,
    /// Connection refused
    ConnectionRefused = 204,
    /// Connection timeout
    ConnectionTimeout = 205,

    // Encryption/Decryption errors (3xx)
    /// Decryption failed
    DecryptionFailed = 300,
    /// Encryption failed
    EncryptionFailed = 301,
    /// Invalid ciphertext
    InvalidCiphertext = 302,
    /// Key derivation failed
    KeyDerivationFailed = 303,

    // Protocol errors (4xx)
    /// Invalid cell format
    InvalidCellFormat = 400,
    /// Unsupported protocol version
    UnsupportedVersion = 401,
    /// Protocol violation
    ProtocolViolation = 402,
    /// Invalid state transition
    InvalidStateTransition = 403,

    // Resource errors (5xx)
    /// Resource exhausted
    ResourceExhausted = 500,
    /// Circuit limit exceeded
    CircuitLimitExceeded = 501,
    /// Stream limit exceeded
    StreamLimitExceeded = 502,
    /// Bandwidth exceeded
    BandwidthExceeded = 503,

    // Internal errors (9xx)
    /// Internal error
    InternalError = 900,
    /// Configuration error
    ConfigurationError = 901,
}

impl ErrorCode {
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            ErrorCode::NodeUnreachable
                | ErrorCode::ConnectionTimeout
                | ErrorCode::ResourceExhausted
                | ErrorCode::BandwidthExceeded
        )
    }

    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            ErrorCode::HandshakeFailed
                | ErrorCode::DecryptionFailed
                | ErrorCode::InvalidCiphertext
                | ErrorCode::ProtocolViolation
                | ErrorCode::UnsupportedVersion
        )
    }
}

/// Error context (additional debugging information)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorContext {
    /// Which hop reported the error (0 = first hop, etc.)
    pub hop_index: Option<u8>,
    /// Stream ID if error is stream-specific
    pub stream_id: Option<u16>,
    /// Original operation that failed
    pub operation: String,
    /// Additional context fields
    pub details: HashMap<String, String>,
}

impl ErrorContext {
    pub fn new(operation: impl Into<String>) -> Self {
        Self {
            hop_index: None,
            stream_id: None,
            operation: operation.into(),
            details: HashMap::new(),
        }
    }

    pub fn with_hop(mut self, hop_index: u8) -> Self {
        self.hop_index = Some(hop_index);
        self
    }

    pub fn with_stream(mut self, stream_id: u16) -> Self {
        self.stream_id = Some(stream_id);
        self
    }

    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
}

/// Suggested recovery action
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RecoveryAction {
    /// Retry the operation
    Retry,
    /// Build a new circuit
    RebuildCircuit,
    /// Use a different node
    ChooseDifferentNode,
    /// Reduce load and retry
    ReduceLoad,
    /// No recovery possible
    NoRecovery,
}

/// Relay error payload (sent within relay cells)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayErrorPayload {
    /// Error code
    pub error_code: ErrorCode,
    /// Error message
    pub message: String,
    /// Which stream had the error (if applicable)
    pub stream_id: u16,
}

// ============================================================================
// Fragment Protocol Structures (Phase 2: Parallel Transmission)
// ============================================================================

/// Unique identifier for a fragmented message
/// Uses UUID v4 for global uniqueness across circuits
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MessageId(pub [u8; 16]); // UUID bytes

impl MessageId {
    /// Generate a new random message ID using UUID v4
    pub fn new() -> Self {
        use rand::RngCore;
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);

        // Set version (4) and variant (RFC 4122) bits for UUID v4
        bytes[6] = (bytes[6] & 0x0f) | 0x40; // Version 4
        bytes[8] = (bytes[8] & 0x3f) | 0x80; // Variant RFC 4122

        Self(bytes)
    }
}

impl Default for MessageId {
    fn default() -> Self {
        Self::new()
    }
}

/// Complete message that fits in one cell
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataSinglePayload {
    /// Message data (no fragmentation needed)
    pub data: Vec<u8>,
    /// Optional message ID for tracking
    pub message_id: Option<MessageId>,
}

/// First fragment of a multi-fragment message
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataBeginPayload {
    /// Unique message identifier
    pub message_id: MessageId,

    /// Total number of fragments for this message
    pub total_fragments: u16,

    /// Fragment sequence number (always 0 for DataBegin)
    pub sequence: u16,

    /// Total message size in bytes (for validation)
    pub total_size: u32,

    /// Fragment payload data
    pub data: Vec<u8>,

    /// Optional priority hint (0-255, higher = more urgent)
    pub priority: u8,
}

/// Middle fragment of a multi-fragment message
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataFragmentPayload {
    /// Message identifier (matches DataBegin)
    pub message_id: MessageId,

    /// Fragment sequence number (1 to total_fragments-2)
    pub sequence: u16,

    /// Fragment payload data
    pub data: Vec<u8>,
}

/// Final fragment of a multi-fragment message
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataEndPayload {
    /// Message identifier (matches DataBegin)
    pub message_id: MessageId,

    /// Fragment sequence number (always total_fragments-1)
    pub sequence: u16,

    /// Fragment payload data
    pub data: Vec<u8>,

    /// Optional checksum for entire message (BLAKE3 hash)
    pub checksum: Option<[u8; 32]>,
}

// ============================================================================
// Protocol Constants & Limits
// ============================================================================

/// Maximum message size: 1 MB
pub const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

/// Maximum fragments per message (based on max size)
/// 1 MB / ~1900 bytes per fragment ≈ 540 fragments max
pub const MAX_FRAGMENTS_PER_MESSAGE: u16 = 1024;

/// Effective payload size per fragment cell
/// 2048 (cell) - 5 (header) - 4 (length prefix) - 84 (3×ChaCha20 overhead)
/// - ~20 (RelayPayload overhead) - ~50 (fragment metadata) ≈ 1885 bytes
pub const FRAGMENT_PAYLOAD_SIZE: usize = 1885;

/// Threshold for single-cell optimization
/// If message <= this size, use DataSingle instead of fragmentation
pub const SINGLE_CELL_THRESHOLD: usize = FRAGMENT_PAYLOAD_SIZE;

/// Fragment reassembly timeout (seconds)
pub const FRAGMENT_TIMEOUT_SECS: u64 = 60;

/// Maximum concurrent fragmented messages being reassembled
pub const MAX_PENDING_MESSAGES: usize = 100;

// ============================================================================
// Circuit Assignment Metadata (Internal tracking, not part of wire protocol)
// ============================================================================

use std::time::Instant;

/// Tracks which circuit was used for each fragment
/// (Internal state, not part of wire protocol)
#[derive(Debug, Clone)]
pub struct FragmentCircuitMap {
    /// Message identifier
    pub message_id: MessageId,

    /// Map of sequence number to circuit ID
    pub fragment_circuits: HashMap<u16, u32>,

    /// Timestamp when distribution started
    pub started_at: Instant,
}

impl FragmentCircuitMap {
    /// Create a new fragment circuit map for a message
    pub fn new(message_id: MessageId) -> Self {
        Self {
            message_id,
            fragment_circuits: HashMap::new(),
            started_at: Instant::now(),
        }
    }

    /// Record which circuit a fragment was sent through
    pub fn record_fragment(&mut self, sequence: u16, circuit_id: u32) {
        self.fragment_circuits.insert(sequence, circuit_id);
    }

    /// Get the circuit ID used for a specific fragment
    pub fn get_circuit(&self, sequence: u16) -> Option<u32> {
        self.fragment_circuits.get(&sequence).copied()
    }

    /// Get the elapsed time since distribution started
    pub fn elapsed(&self) -> std::time::Duration {
        self.started_at.elapsed()
    }
}
