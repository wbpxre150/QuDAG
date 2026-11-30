//! Connection keep-alive task.
//!
//! Every `keepalive_interval_secs`, sends Kademlia keep-alive queries to
//! connected high-health peers and re-dials disconnected high-health peers.

use libp2p::PeerId;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};

use crate::dht_manager::DhtCommand;
use crate::health_registry::{HealthRegistry, ADVERTISEMENT_MIN_SCORE};

const MAX_KEEPALIVE_QUERIES_PER_CYCLE: usize = 5;
const MAX_RECONNECT_CONCURRENT: usize = 3;

/// Run the keep-alive loop forever.
pub async fn run_connection_keeper(
    health_registry: Arc<RwLock<HealthRegistry>>,
    command_tx: mpsc::UnboundedSender<DhtCommand>,
    interval: Duration,
) {
    let mut interval_timer = tokio::time::interval(interval);
    let mut reconnecting: HashSet<PeerId> = HashSet::new();

    loop {
        interval_timer.tick().await;

        // 1. Keep-alive queries to connected high-health peers
        {
            let registry = health_registry.read().await;
            let high_health = registry.get_high_health_peers(ADVERTISEMENT_MIN_SCORE);
            for peer_id in high_health.iter().take(MAX_KEEPALIVE_QUERIES_PER_CYCLE) {
                if let Err(e) = command_tx.send(DhtCommand::KeepAliveQuery(*peer_id)) {
                    tracing::error!("Failed to send keep-alive command: {}", e);
                }
            }
        }

        // 2. Re-dial disconnected high-health peers
        {
            let registry = health_registry.read().await;
            let disconnected =
                registry.get_disconnected_high_health_peers(ADVERTISEMENT_MIN_SCORE);

            let available = MAX_RECONNECT_CONCURRENT.saturating_sub(reconnecting.len());
            for (peer_id, addr) in disconnected.iter().take(available) {
                if reconnecting.contains(peer_id) {
                    continue;
                }
                if command_tx.send(DhtCommand::DialPeer(*peer_id, addr.clone())).is_ok() {
                    reconnecting.insert(*peer_id);
                }
            }
        }

        // Clear reconnecting entries that are connected again
        {
            let registry = health_registry.read().await;
            let connected: HashSet<PeerId> = registry
                .get_high_health_peers(ADVERTISEMENT_MIN_SCORE)
                .into_iter()
                .collect();
            reconnecting.retain(|p| !connected.contains(p));
        }
    }
}
