//! Node role configuration for the onion network.
//!
//! Defines whether a node operates as a client (regular identity)
//! or relay (stable infrastructure identity with a vanity PeerID prefix).

use libp2p::identity::Keypair;
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

/// Node role in the onion network
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum NodeRole {
    /// Client node: uses the node's regular identity
    #[default]
    Client,

    /// Relay node: uses a stable vanity-prefixed identity for infrastructure
    Relay,
}

impl NodeRole {
    pub fn is_client(&self) -> bool {
        matches!(self, NodeRole::Client)
    }

    pub fn is_relay(&self) -> bool {
        matches!(self, NodeRole::Relay)
    }
}

/// Relay node PeerID prefix (first 2 bytes of the key data)
///
/// Relay nodes generate keypairs with PeerIDs that start with this prefix.
/// This allows instant relay detection without DHT queries or protocol exchanges.
///
/// Pattern: 0x524C = "RL" in ASCII
pub const RELAY_PEERID_PREFIX: [u8; 2] = [0x52, 0x4C]; // "RL"

/// Testnet relay node PeerID prefix (first byte of the key data)
///
/// Testnet relay nodes use a single-byte prefix for instant generation.
/// This is only for testing and provides minimal Sybil attack resistance.
///
/// Pattern: 0x52 = "R" in ASCII
/// Expected attempts: ~256 (2^8) vs ~65K for production 2-byte prefix
/// Expected time: < 0.1 seconds (essentially instant) vs 10-15 seconds
pub const TESTNET_RELAY_PREFIX: [u8; 1] = [0x52]; // "R"

/// Offset in `PeerId::to_bytes()` where the Ed25519 public key data begins.
///
/// libp2p PeerID format for Ed25519 keys (discovered through testing):
/// - Byte 0: 0x00 (multihash code for identity)
/// - Byte 1: 0x24 (36 = total length)
/// - Bytes 2-5: 0x08 0x01 0x12 0x20 (protobuf encoding)
/// - Bytes 6+: actual Ed25519 public key data (32 bytes)
///
/// The hash/key data starts at offset 6, NOT offset 3.
pub const PEERID_PREFIX_OFFSET: usize = 6;

/// Check whether a PeerID byte encoding has `prefix` at [`PEERID_PREFIX_OFFSET`].
///
/// The byte-level core of the PeerID prefix checks, exposed so the matchers
/// can be unit-tested on synthetic encodings without running the vanity
/// generation loops.
pub fn has_peerid_prefix(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.len() >= PEERID_PREFIX_OFFSET + prefix.len()
        && bytes[PEERID_PREFIX_OFFSET..PEERID_PREFIX_OFFSET + prefix.len()] == prefix[..]
}

/// Check if a PeerID belongs to a relay node
///
/// This examines the PeerID hash to detect the relay prefix.
/// Accepts both 2-byte prefix ("RL") for production relays
/// and 1-byte prefix ("R") for testnet relays.
///
/// # Arguments
/// * `peer_id` - The PeerID to check
///
/// # Returns
/// `true` if the PeerID has a relay prefix (either production or testnet), `false` otherwise
pub fn is_relay_peerid(peer_id: &libp2p::PeerId) -> bool {
    let bytes = peer_id.to_bytes();
    has_peerid_prefix(&bytes, &RELAY_PEERID_PREFIX)
        || has_peerid_prefix(&bytes, &TESTNET_RELAY_PREFIX)
}

/// Check if a PeerID belongs to a PRODUCTION relay node (2-byte "RL" prefix)
///
/// This is stricter than [`is_relay_peerid`] and only accepts the 2-byte "RL" prefix.
///
/// # Arguments
/// * `peer_id` - The PeerID to check
///
/// # Returns
/// `true` if the PeerID has the "RL" prefix, `false` otherwise
pub fn is_production_relay_peerid(peer_id: &libp2p::PeerId) -> bool {
    has_peerid_prefix(&peer_id.to_bytes(), &RELAY_PEERID_PREFIX)
}

/// Check if a PeerID belongs to a TESTNET relay node (1-byte "R" prefix)
///
/// This only checks for the single-byte testnet prefix.
///
/// # Arguments
/// * `peer_id` - The PeerID to check
///
/// # Returns
/// `true` if the PeerID has the "R" prefix, `false` otherwise
pub fn is_testnet_relay_peerid(peer_id: &libp2p::PeerId) -> bool {
    has_peerid_prefix(&peer_id.to_bytes(), &TESTNET_RELAY_PREFIX)
}

/// Generate a keypair that produces a PeerID with the relay prefix
///
/// This performs vanity address generation by repeatedly creating keypairs
/// until one produces a PeerID starting with RELAY_PEERID_PREFIX ("RL").
///
/// **Performance:** On average, requires ~65,536 attempts (2^16).
/// Typical generation time: 10-15 seconds on modern CPU.
///
/// **Note:** This provides strong Sybil attack resistance while maintaining
/// reasonable generation time for relay node setup.
pub fn generate_relay_keypair() -> Keypair {
    info!("Generating relay keypair with 'RL' prefix (2-byte)...");
    info!("This may take 10-15 seconds (vanity address generation)");

    let mut attempts = 0u64;
    let start = std::time::Instant::now();

    loop {
        attempts += 1;

        // Generate random keypair
        let keypair = Keypair::generate_ed25519();
        let peer_id = keypair.public().to_peer_id();

        // Check if it has the FULL relay prefix (production only)
        if is_production_relay_peerid(&peer_id) {
            let elapsed = start.elapsed();
            info!(
                "Generated relay PeerID {} after {} attempts in {:.1}s",
                peer_id,
                attempts,
                elapsed.as_secs_f64()
            );
            return keypair;
        }

        // Log progress every 100k attempts
        if attempts.is_multiple_of(100_000) {
            debug!(
                "Vanity generation: {} attempts, {:.1}s elapsed",
                attempts,
                start.elapsed().as_secs_f64()
            );
        }
    }
}

/// Generate a testnet relay keypair with 1-byte prefix
///
/// This performs instant vanity address generation using a 1-byte prefix ("R")
/// instead of the full 2-byte prefix ("RL"). Suitable for testing only.
///
/// **Performance:** On average, requires ~256 attempts (2^8).
/// Typical generation time: < 0.1 seconds (essentially instant) on modern CPU.
///
/// **Security:** Provides minimal Sybil attack resistance.
/// Only use for testing, never in production.
pub fn generate_testnet_relay_keypair() -> Keypair {
    info!(
        "Generating testnet relay keypair with prefix {:?}...",
        TESTNET_RELAY_PREFIX
    );
    info!("Using 1-byte prefix for instant generation (testnet only)");

    let mut attempts = 0u64;
    let start = std::time::Instant::now();

    loop {
        attempts += 1;

        // Generate random keypair
        let keypair = Keypair::generate_ed25519();
        let peer_id = keypair.public().to_peer_id();

        // Check for 1-byte "R" prefix using the testnet checking function
        if is_testnet_relay_peerid(&peer_id) {
            let elapsed = start.elapsed();
            info!(
                "Generated testnet relay PeerID {} after {} attempts in {:.3}s",
                peer_id,
                attempts,
                elapsed.as_secs_f64()
            );
            return keypair;
        }

        // Log progress every 100 attempts (frequent for debugging)
        if attempts.is_multiple_of(100) {
            debug!(
                "Testnet vanity generation: {} attempts, {:.3}s elapsed",
                attempts,
                start.elapsed().as_secs_f64()
            );
        }
    }
}
