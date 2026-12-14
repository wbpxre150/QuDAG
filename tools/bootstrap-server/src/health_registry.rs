//! Peer health tracking and scoring.
//!
//! Tracks connected peers with metadata, calculates health scores, and
//! provides sampling of healthy peers for the `/bootstrap` endpoint.
//!
//! Peer sampling is a random `rand::choose_multiple` draw over the connected
//! peers (the server's own peer id excluded defensively), so repeated
//! `/bootstrap` calls hand out different orderings of the directory.
//! `ADVERTISEMENT_MIN_SCORE` still gates the connection keeper and the
//! `/health` healthy-peer count.

use libp2p::{Multiaddr, PeerId};
use rand::seq::SliceRandom;
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Minimum health score for a peer to be advertised via `/bootstrap`.
pub const ADVERTISEMENT_MIN_SCORE: u8 = 2;

/// Metadata for a tracked peer
#[derive(Debug, Clone)]
pub struct PeerMetadata {
    /// Peer ID
    pub peer_id: PeerId,
    /// Network address (multiaddr)
    pub multiaddr: Multiaddr,
    /// Timestamp when first seen (Unix timestamp)
    pub first_seen: u64,
    /// Timestamp when last seen (Unix timestamp)
    pub last_seen: u64,
    /// Timestamp when last connected (Unix timestamp)
    pub last_connection_time: u64,
    /// Number of times connected
    pub connection_count: u32,
    /// Number of times disconnected
    pub disconnection_count: u32,
    /// Health score (0-5)
    pub health_score: u8,
    /// Currently connected
    pub is_connected: bool,
    /// Number of active connections
    pub active_connections: u32,
    /// Last successful ping timestamp
    pub last_ping_success: Option<u64>,
    /// Last failed ping timestamp
    pub last_ping_failure: Option<u64>,
    /// Number of successful pings
    pub ping_success_count: u32,
    /// Number of failed pings
    pub ping_failure_count: u32,
    /// Last activity timestamp (successful ping or message)
    pub last_activity: u64,
}

/// Registry for tracking peers and picking which ones to advertise
pub struct HealthRegistry {
    /// Map of peer ID to metadata
    peers: HashMap<PeerId, PeerMetadata>,
    /// Bootstrap mode (returns all connected peers, ignoring health score)
    bootstrap_mode: bool,
    /// Number of peers required to exit bootstrap mode
    bootstrap_threshold: usize,
}

impl HealthRegistry {
    /// Create a new health registry with default threshold (10)
    pub fn new() -> Self {
        Self::with_threshold(10)
    }

    /// Create a new health registry with a custom bootstrap threshold
    pub fn with_threshold(threshold: usize) -> Self {
        Self {
            peers: HashMap::new(),
            bootstrap_mode: true,
            bootstrap_threshold: threshold,
        }
    }

    /// Update a peer's listening address (from Identify protocol)
    pub fn update_peer_address(&mut self, peer_id: PeerId, multiaddr: Multiaddr) {
        let now = Self::current_timestamp();

        if let Some(metadata) = self.peers.get_mut(&peer_id) {
            if metadata.multiaddr != multiaddr {
                tracing::info!(
                    "Updating listening address for peer {} from {} to {}",
                    peer_id,
                    metadata.multiaddr,
                    multiaddr
                );
                metadata.multiaddr = multiaddr;
            }
            metadata.last_seen = now;
        } else {
            let metadata = PeerMetadata {
                peer_id,
                multiaddr: multiaddr.clone(),
                first_seen: now,
                last_seen: now,
                last_connection_time: now,
                connection_count: 1,
                disconnection_count: 0,
                health_score: 1,
                is_connected: true,
                active_connections: 1,
                last_ping_success: None,
                last_ping_failure: None,
                ping_success_count: 0,
                ping_failure_count: 0,
                last_activity: now,
            };

            tracing::info!(
                "New peer from Identify: {} (multiaddr: {}, bootstrap_mode: {})",
                peer_id,
                multiaddr,
                self.bootstrap_mode
            );

            self.peers.insert(peer_id, metadata);
            self.check_bootstrap_mode_exit();
        }
    }

    /// Add a peer to the registry or update if already exists
    pub fn add_peer(&mut self, peer_id: PeerId, multiaddr: Multiaddr) {
        let now = Self::current_timestamp();

        if let Some(metadata) = self.peers.get_mut(&peer_id) {
            metadata.last_seen = now;
            metadata.last_connection_time = now;
            metadata.connection_count += 1;
            metadata.active_connections += 1;
            metadata.is_connected = true;

            let health_score = Self::calculate_health_score_static(metadata);
            metadata.health_score = health_score;

            tracing::info!(
                "Peer reconnected: {} (score: {}, total_connections: {}, active: {})",
                peer_id,
                metadata.health_score,
                metadata.connection_count,
                metadata.active_connections
            );
        } else {
            let metadata = PeerMetadata {
                peer_id,
                multiaddr: multiaddr.clone(),
                first_seen: now,
                last_seen: now,
                last_connection_time: now,
                connection_count: 1,
                disconnection_count: 0,
                health_score: 1,
                is_connected: true,
                active_connections: 1,
                last_ping_success: None,
                last_ping_failure: None,
                ping_success_count: 0,
                ping_failure_count: 0,
                last_activity: now,
            };

            tracing::info!(
                "New peer: {} (multiaddr: {}, bootstrap_mode: {}, active_connections: 1)",
                peer_id,
                multiaddr,
                self.bootstrap_mode
            );

            self.peers.insert(peer_id, metadata);
            self.check_bootstrap_mode_exit();
        }
    }

    /// Record a peer discovered via the DHT (discovery is not connectivity).
    ///
    /// Unknown peers are inserted with `is_connected: false` and zero active
    /// connections, so `get_random_healthy_peers` never advertises them and
    /// `decay` can reclaim peers that never connect. If the peer is already
    /// known (a truly connected peer was already ingested via
    /// `ConnectionEstablished`), its connection state is kept and only the
    /// address and freshness timestamps are refreshed.
    pub fn record_discovered_peer(&mut self, peer_id: PeerId, multiaddr: Multiaddr) {
        let now = Self::current_timestamp();

        if let Some(metadata) = self.peers.get_mut(&peer_id) {
            metadata.multiaddr = multiaddr;
            metadata.last_seen = now;
            metadata.last_activity = now;
            tracing::debug!("Refreshed discovered peer: {}", peer_id);
        } else {
            let metadata = PeerMetadata {
                peer_id,
                multiaddr,
                first_seen: now,
                last_seen: now,
                last_connection_time: 0,
                connection_count: 0,
                disconnection_count: 0,
                health_score: 0,
                is_connected: false,
                active_connections: 0,
                last_ping_success: None,
                last_ping_failure: None,
                ping_success_count: 0,
                ping_failure_count: 0,
                last_activity: now,
            };

            tracing::info!("Discovered peer (not yet connected): {}", peer_id);

            self.peers.insert(peer_id, metadata);
        }
    }

    /// Mark a peer as disconnected (one connection closed)
    pub fn mark_disconnected(&mut self, peer_id: PeerId) {
        if let Some(metadata) = self.peers.get_mut(&peer_id) {
            let now = Self::current_timestamp();

            metadata.active_connections = metadata.active_connections.saturating_sub(1);

            tracing::debug!(
                "Connection closed for peer {}: active_connections: {}",
                peer_id,
                metadata.active_connections
            );

            if metadata.active_connections == 0 {
                let time_since_connect = now.saturating_sub(metadata.last_connection_time);

                // LibP2P pruning: disconnected within 5s of connecting, not penalized
                if time_since_connect < 5 {
                    tracing::debug!(
                        "Peer {} fully disconnected {}s after connecting (pruning), not penalizing",
                        peer_id,
                        time_since_connect
                    );
                    metadata.is_connected = false;
                    return;
                }

                metadata.is_connected = false;
                metadata.disconnection_count += 1;

                let health_score = Self::calculate_health_score_static(metadata);
                metadata.health_score = health_score;

                tracing::info!(
                    "Peer fully disconnected: {} (score: {}, disconnects: {})",
                    peer_id,
                    metadata.health_score,
                    metadata.disconnection_count
                );
            }
        }
    }

    /// Get up to `count` eligible peers for advertisement.
    ///
    /// Eligibility is `is_connected` in both modes (no health-score gate
    /// here); the server's own peer id is excluded defensively. The sample
    /// is a random draw (`rand::choose_multiple`), capped at `count`.
    pub fn get_random_healthy_peers(&self, count: usize, self_peer_id: PeerId) -> Vec<Multiaddr> {
        let eligible: Vec<&PeerMetadata> = self
            .peers
            .values()
            .filter(|p| p.is_connected && p.peer_id != self_peer_id)
            .collect();

        if eligible.is_empty() {
            return Vec::new();
        }

        let sample_count = count.min(eligible.len());
        let mut rng = rand::thread_rng();

        eligible
            .choose_multiple(&mut rng, sample_count)
            .copied()
            .map(|p| {
                let mut addr = p.multiaddr.clone();
                // Only push the /p2p suffix when missing: kad ingestion may
                // have stored an address that already carries it.
                if !addr
                    .iter()
                    .any(|proto| matches!(proto, libp2p::multiaddr::Protocol::P2p(_)))
                {
                    addr.push(libp2p::multiaddr::Protocol::P2p(p.peer_id));
                }
                addr
            })
            .collect()
    }

    /// Get statistics about the registry
    pub fn get_stats(&self) -> HealthStats {
        let total_peers = self.peers.len();
        let connected_peers = self.peers.values().filter(|p| p.is_connected).count();
        let healthy_peers = self
            .peers
            .values()
            .filter(|p| p.is_connected && p.health_score >= ADVERTISEMENT_MIN_SCORE)
            .count();

        HealthStats {
            total_peers,
            connected_peers,
            healthy_peers,
            bootstrap_mode: self.bootstrap_mode,
        }
    }

    /// Get current bootstrap mode status
    pub fn is_bootstrap_mode(&self) -> bool {
        self.bootstrap_mode
    }

    /// Total number of known peers (connected or not)
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Whether the peer is known to the registry at all.
    pub fn has_peer(&self, peer_id: PeerId) -> bool {
        self.peers.contains_key(&peer_id)
    }

    /// Whether the peer is currently connected (per the registry).
    pub fn is_connected(&self, peer_id: PeerId) -> bool {
        self.peers
            .get(&peer_id)
            .is_some_and(|metadata| metadata.is_connected)
    }

    /// Check if we have enough peers to exit bootstrap mode
    fn check_bootstrap_mode_exit(&mut self) {
        if !self.bootstrap_mode {
            return;
        }

        let total_count = self.peers.len();

        if total_count >= self.bootstrap_threshold {
            tracing::info!(
                "Exiting bootstrap mode: {} peers (threshold: {})",
                total_count,
                self.bootstrap_threshold
            );

            self.bootstrap_mode = false;
        }
    }

    /// Decay mechanism: remove peers that have been disconnected and silent
    /// for `stale_secs`
    pub fn decay(&mut self, stale_secs: u64) {
        let now = Self::current_timestamp();

        let stale_peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, metadata)| {
                !metadata.is_connected && (now.saturating_sub(metadata.last_activity)) > stale_secs
            })
            .map(|(peer_id, _)| *peer_id)
            .collect();

        for peer_id in stale_peers {
            tracing::info!("Removing stale peer: {}", peer_id);
            self.peers.remove(&peer_id);
        }
    }

    /// Record successful ping
    pub fn record_ping_success(&mut self, peer_id: PeerId, _rtt: Duration) {
        if let Some(metadata) = self.peers.get_mut(&peer_id) {
            let now = Self::current_timestamp();
            metadata.last_ping_success = Some(now);
            metadata.ping_success_count += 1;
            metadata.last_activity = now;
            metadata.last_seen = now;

            metadata.health_score = Self::calculate_health_score_static(metadata);
        }
    }

    /// Record failed ping
    pub fn record_ping_failure(&mut self, peer_id: PeerId) {
        if let Some(metadata) = self.peers.get_mut(&peer_id) {
            let now = Self::current_timestamp();
            metadata.last_ping_failure = Some(now);
            metadata.ping_failure_count += 1;

            metadata.health_score = Self::calculate_health_score_static(metadata);
        }
    }

    /// Get connected high-health peers (score >= min_score)
    pub fn get_high_health_peers(&self, min_score: u8) -> Vec<PeerId> {
        self.peers
            .iter()
            .filter(|(_, metadata)| metadata.is_connected && metadata.health_score >= min_score)
            .map(|(peer_id, _)| *peer_id)
            .collect()
    }

    /// Get disconnected high-health peers for reconnection
    pub fn get_disconnected_high_health_peers(&self, min_score: u8) -> Vec<(PeerId, Multiaddr)> {
        self.peers
            .iter()
            .filter(|(_, metadata)| !metadata.is_connected && metadata.health_score >= min_score)
            .map(|(peer_id, metadata)| (*peer_id, metadata.multiaddr.clone()))
            .collect()
    }

    /// Calculate health score (0-5)
    ///
    /// - Connected = +1
    /// - Stable connection (>10 minutes) = +1
    /// - Long-term uptime (>1 hour) = +1
    /// - Good reconnection ratio (>70%) = +1
    /// - Multiple successful connections (>=3) = +1
    /// - Recent ping success bonus (<10 minutes) = +1 (capped at 5)
    fn calculate_health_score_static(metadata: &PeerMetadata) -> u8 {
        let mut score = 0u8;

        if metadata.is_connected {
            score += 1;
        }

        let now = Self::current_timestamp();
        let uptime = now.saturating_sub(metadata.first_seen);
        if uptime > 600 {
            score += 1;
        }
        if uptime > 3600 {
            score += 1;
        }

        if metadata.connection_count > 0 {
            let reconnect_ratio = metadata.connection_count as f32
                / (metadata.connection_count + metadata.disconnection_count) as f32;
            if reconnect_ratio > 0.7 {
                score += 1;
            }
        }

        if metadata.connection_count >= 3 {
            score += 1;
        }

        if let Some(last_ping) = metadata.last_ping_success {
            if now.saturating_sub(last_ping) < 600 {
                score = (score + 1).min(5);
            }
        }

        score.min(5)
    }

    /// Get current Unix timestamp in seconds
    fn current_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

impl Default for HealthRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Health statistics for the registry
#[derive(Debug, Clone, serde::Serialize)]
pub struct HealthStats {
    /// Total number of peers tracked
    pub total_peers: usize,
    /// Number of currently connected peers
    pub connected_peers: usize,
    /// Number of healthy peers (connected with score >= 2)
    pub healthy_peers: usize,
    /// Bootstrap mode active (returns all connected peers)
    pub bootstrap_mode: bool,
}
