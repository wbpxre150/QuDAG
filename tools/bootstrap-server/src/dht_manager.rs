//! DHT connection management for the bootstrap server.
//!
//! Owns the libp2p swarm (identify + ping + kad) used to track peer health
//! and to answer connection-keeper commands (keep-alive queries / reconnects).

use futures::StreamExt;
use libp2p::{
    identify,
    kad::{self, store::MemoryStore},
    ping,
    swarm::{NetworkBehaviour, SwarmEvent},
    Swarm, SwarmBuilder, Multiaddr, PeerId,
};
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};

use crate::health_registry::HealthRegistry;

/// Commands accepted by the DHT manager from the keep-alive task.
#[derive(Debug)]
pub enum DhtCommand {
    /// Send a keep-alive query to a peer
    KeepAliveQuery(PeerId),
    /// Dial a peer at the given address
    DialPeer(PeerId, Multiaddr),
}

/// Network behaviour combining Kademlia, Identify and Ping.
#[derive(NetworkBehaviour)]
pub struct BootstrapBehaviour {
    /// Kademlia DHT (server mode)
    pub kademlia: kad::Behaviour<MemoryStore>,
    /// Identify protocol for peer metadata
    pub identify: identify::Behaviour,
    /// Ping for connection health checks
    pub ping: ping::Behaviour,
}

/// Build the bootstrap-server swarm with the given keypair and port.
pub fn build_swarm(
    keypair: libp2p::identity::Keypair,
    p2p_port: u16,
) -> Result<(Swarm<BootstrapBehaviour>, Multiaddr), Box<dyn std::error::Error + Send + Sync>> {
    let local_peer_id = PeerId::from(keypair.public());

    let swarm_config = libp2p::swarm::Config::with_tokio_executor()
        .with_idle_connection_timeout(std::time::Duration::MAX);

    let mut swarm = SwarmBuilder::with_existing_identity(keypair.clone())
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default(),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )?
        .with_behaviour(|key| {
            let mut kad_config = kad::Config::default();
            kad_config.set_replication_factor(
                std::num::NonZeroUsize::new(7).unwrap(),
            );

            let mut kademlia =
                kad::Behaviour::with_config(local_peer_id, MemoryStore::new(local_peer_id), kad_config);

            // Passive server mode: no active queries, just serve
            kademlia.set_mode(Some(kad::Mode::Server));

            let identify = identify::Behaviour::new(identify::Config::new(
                "/qudag/bootstrap/1.0.0".to_string(),
                key.public(),
            ));

            let ping = ping::Behaviour::new(
                ping::Config::new().with_interval(std::time::Duration::from_secs(30)),
            );

            Ok(BootstrapBehaviour {
                kademlia,
                identify,
                ping,
            })
        })?
        .with_swarm_config(|_| swarm_config)
        .build();

    let listen_multiaddr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{}", p2p_port).parse()?;
    swarm.listen_on(listen_multiaddr.clone())?;

    tracing::info!("DHT listening on 0.0.0.0:{} (passive mode)", p2p_port);

    Ok((swarm, listen_multiaddr))
}

/// Run the swarm event loop + command loop forever.
pub async fn run_swarm(
    mut swarm: Swarm<BootstrapBehaviour>,
    health_registry: Arc<RwLock<HealthRegistry>>,
    mut command_rx: mpsc::UnboundedReceiver<DhtCommand>,
) {
    loop {
        tokio::select! {
            event = swarm.next() => {
                let Some(event) = event else { break };
                handle_swarm_event(event, &mut swarm, &health_registry).await;
            }
            Some(command) = command_rx.recv() => {
                handle_command(command, &mut swarm).await;
            }
        }
    }
}

async fn handle_swarm_event(
    event: SwarmEvent<BootstrapBehaviourEvent>,
    _swarm: &mut Swarm<BootstrapBehaviour>,
    health_registry: &Arc<RwLock<HealthRegistry>>,
) {
    match event {
        SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
            let mut registry = health_registry.write().await;
            registry.add_peer(peer_id, endpoint.get_remote_address().clone());
        }
        SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
            match &cause {
                Some(err) => tracing::info!("Connection closed: {} (cause: {:?})", peer_id, err),
                None => tracing::debug!("Connection closed gracefully: {}", peer_id),
            }
            let mut registry = health_registry.write().await;
            registry.mark_disconnected(peer_id);
        }
        SwarmEvent::Behaviour(event) => handle_behaviour_event(event, health_registry).await,
        _ => {}
    }
}

async fn handle_behaviour_event(
    event: BootstrapBehaviourEvent,
    health_registry: &Arc<RwLock<HealthRegistry>>,
) {
    match event {
        BootstrapBehaviourEvent::Kademlia(kad_event) => {
            match kad_event {
                kad::Event::RoutingUpdated { peer, .. } => {
                    tracing::debug!("Routing table updated: {}", peer);
                }
                kad::Event::InboundRequest { request } => {
                    tracing::debug!("DHT inbound request: {:?}", request);
                }
                _ => {}
            }
        }
        BootstrapBehaviourEvent::Identify(identify_event) => {
            if let identify::Event::Received { peer_id, info, .. } = identify_event {
                tracing::debug!(
                    "Identify from {}: protocols={:?}, agent={}, listen_addrs={:?}",
                    peer_id,
                    info.protocols,
                    info.agent_version,
                    info.listen_addrs
                );

                if let Some(best_addr) = select_best_external_address(&info.listen_addrs) {
                    let mut registry = health_registry.write().await;
                    registry.update_peer_address(peer_id, best_addr);
                } else {
                    tracing::warn!(
                        "Identify from {} has no usable external addresses (got {:?})",
                        peer_id,
                        info.listen_addrs
                    );
                }
            }
        }
        BootstrapBehaviourEvent::Ping(ping_event) => match ping_event.result {
            Ok(duration) => {
                let mut registry = health_registry.write().await;
                registry.record_ping_success(ping_event.peer, duration);
            }
            Err(e) => {
                tracing::warn!("Ping failed for {}: {:?}", ping_event.peer, e);
                let mut registry = health_registry.write().await;
                registry.record_ping_failure(ping_event.peer);
            }
        },
    }
}

async fn handle_command(command: DhtCommand, swarm: &mut Swarm<BootstrapBehaviour>) {
    match command {
        DhtCommand::KeepAliveQuery(peer_id) => {
            let query_id = swarm.behaviour_mut().kademlia.get_closest_peers(peer_id);
            tracing::trace!(
                "Keep-alive query sent to {} (query_id: {:?})",
                peer_id,
                query_id
            );
        }
        DhtCommand::DialPeer(peer_id, multiaddr) => {
            tracing::info!(
                "Attempting reconnection to high-health peer: {} at {}",
                peer_id,
                multiaddr
            );
            if let Err(e) = swarm.dial(multiaddr.clone()) {
                tracing::warn!("Failed to initiate dial to {}: {:?}", peer_id, e);
            }
        }
    }
}

/// Select the best external address from a list of multiaddrs.
/// Filters out localhost and unspecified addresses; prefers private LAN IPv4.
fn select_best_external_address(addrs: &[Multiaddr]) -> Option<Multiaddr> {
    use libp2p::multiaddr::Protocol;

    let mut candidates: Vec<(&Multiaddr, u8)> = addrs
        .iter()
        .filter_map(|addr| {
            let mut ip_str = None;
            let mut is_ipv4 = false;
            let mut is_ipv6 = false;

            for component in addr.iter() {
                match component {
                    Protocol::Ip4(ip) => {
                        ip_str = Some(ip.to_string());
                        is_ipv4 = true;
                        break;
                    }
                    Protocol::Ip6(ip) => {
                        ip_str = Some(ip.to_string());
                        is_ipv6 = true;
                        break;
                    }
                    _ => {}
                }
            }

            let ip = ip_str?;

            if ip.starts_with("127.") || ip == "::1" || ip == "::" || ip.starts_with("0.0.0.0") {
                return None;
            }

            let score = if is_ipv4 {
                if ip.starts_with("192.168.") || ip.starts_with("10.") {
                    100
                } else {
                    50
                }
            } else if is_ipv6 {
                10
            } else {
                1
            };

            Some((addr, score))
        })
        .collect();

    candidates.sort_by_key(|(_, score)| std::cmp::Reverse(*score));

    candidates.first().map(|(addr, _)| (*addr).clone())
}
