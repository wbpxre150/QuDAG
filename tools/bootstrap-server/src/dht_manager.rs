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
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};

use crate::health_registry::HealthRegistry;

/// How often the swarm runs a random-target `get_closest_peers` walk to
/// discover peers without anyone dialing us.
const DHT_WALK_INTERVAL: Duration = Duration::from_secs(60);

/// Cap on simultaneous discovery dials issued from kad `RoutablePeer` /
/// `PendingRoutablePeer` events, so one busy DHT window cannot spawn an
/// unbounded dial storm.
const MAX_DISCOVERY_DIALS: usize = 8;

/// Build the server's own advertised multiaddr from `--advertise-host`.
///
/// An IPv4/IPv6 literal becomes `/ip4/<ip>/tcp/<p2p_port>/p2p/<peer_id>`
/// (or `/ip6/...`); anything else is treated as a DNS name and becomes
/// `/dns4/<name>/tcp/<p2p_port>/p2p/<peer_id>`. Unspecified addresses
/// (`0.0.0.0` / `::`) are rejected: the server must never advertise them.
pub fn build_advertise_multiaddr(
    host: &str,
    p2p_port: u16,
    peer_id: PeerId,
) -> Result<Multiaddr, String> {
    use libp2p::multiaddr::Protocol;

    let mut addr = Multiaddr::empty();

    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        if ip.is_unspecified() {
            return Err(format!(
                "unspecified address '{}' cannot be advertised",
                host
            ));
        }
        addr.push(Protocol::Ip4(ip));
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        if ip.is_unspecified() {
            return Err(format!(
                "unspecified address '{}' cannot be advertised",
                host
            ));
        }
        addr.push(Protocol::Ip6(ip));
    } else if host.is_empty() {
        return Err("empty advertise host".to_string());
    } else {
        addr.push(Protocol::Dns4(std::borrow::Cow::Borrowed(host)));
    }

    addr.push(Protocol::Tcp(p2p_port));
    addr.push(Protocol::P2p(peer_id));

    Ok(addr)
}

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

            // Server mode: still permits initiating queries (bootstrap, walks)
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

    tracing::info!("DHT listening on 0.0.0.0:{} (server mode)", p2p_port);

    Ok((swarm, listen_multiaddr))
}

/// Run the swarm event loop + command loop forever.
///
/// `own_advertised_addr` is filled from identify's observed address while
/// `advertise_fixed` is false (i.e. `--advertise-host` was not given); when
/// fixed, the value stored by the caller is never overwritten.
pub async fn run_swarm(
    mut swarm: Swarm<BootstrapBehaviour>,
    health_registry: Arc<RwLock<HealthRegistry>>,
    mut command_rx: mpsc::UnboundedReceiver<DhtCommand>,
    own_advertised_addr: Arc<RwLock<Option<Multiaddr>>>,
    advertise_fixed: bool,
) {
    let mut walk_interval = tokio::time::interval(DHT_WALK_INTERVAL);
    // Consume the immediate first tick so the first random walk lands one
    // interval in.
    walk_interval.tick().await;

    // Peers we issued a discovery dial for but have not seen connect yet.
    let mut in_flight_dials: HashSet<PeerId> = HashSet::new();

    loop {
        tokio::select! {
            event = swarm.next() => {
                let Some(event) = event else { break };
                handle_swarm_event(
                    event,
                    &mut swarm,
                    &health_registry,
                    &own_advertised_addr,
                    advertise_fixed,
                    &mut in_flight_dials,
                )
                .await;
            }
            Some(command) = command_rx.recv() => {
                handle_command(command, &mut swarm).await;
            }
            _ = walk_interval.tick() => {
                // Random-target walk: discovers peers without anyone dialing us.
                let target = PeerId::random();
                tracing::debug!("DHT walk: get_closest_peers({})", target);
                swarm.behaviour_mut().kademlia.get_closest_peers(target);
            }
        }
    }
}

async fn handle_swarm_event(
    event: SwarmEvent<BootstrapBehaviourEvent>,
    swarm: &mut Swarm<BootstrapBehaviour>,
    health_registry: &Arc<RwLock<HealthRegistry>>,
    own_advertised_addr: &Arc<RwLock<Option<Multiaddr>>>,
    advertise_fixed: bool,
    in_flight_dials: &mut HashSet<PeerId>,
) {
    match event {
        SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
            in_flight_dials.remove(&peer_id);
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
        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
            if let Some(peer_id) = peer_id {
                in_flight_dials.remove(&peer_id);
            }
            tracing::warn!("Outgoing connection error: {:?}", error);
        }
        SwarmEvent::Behaviour(event) => {
            handle_behaviour_event(
                event,
                swarm,
                health_registry,
                own_advertised_addr,
                advertise_fixed,
                in_flight_dials,
            )
            .await
        }
        _ => {}
    }
}

async fn handle_behaviour_event(
    event: BootstrapBehaviourEvent,
    swarm: &mut Swarm<BootstrapBehaviour>,
    health_registry: &Arc<RwLock<HealthRegistry>>,
    own_advertised_addr: &Arc<RwLock<Option<Multiaddr>>>,
    advertise_fixed: bool,
    in_flight_dials: &mut HashSet<PeerId>,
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
                kad::Event::RoutablePeer { peer, address }
                | kad::Event::PendingRoutablePeer { peer, address } => {
                    tracing::debug!("DHT discovered peer {} at {}", peer, address);

                    // Ingest the discovered address into the registry.
                    let connected = {
                        let mut registry = health_registry.write().await;
                        let known = registry.has_peer(peer);
                        let connected = registry.is_connected(peer);
                        let mut addr = address.clone();
                        if !addr
                            .iter()
                            .any(|proto| matches!(proto, libp2p::multiaddr::Protocol::P2p(_)))
                        {
                            addr.push(libp2p::multiaddr::Protocol::P2p(peer));
                        }
                        if known {
                            registry.update_peer_address(peer, addr);
                        } else {
                            registry.add_peer(peer, addr);
                        }
                        connected
                    };

                    // Dial discovered peers that are not connected yet, under
                    // a small in-flight cap so a busy DHT window cannot spawn
                    // an unbounded dial storm.
                    if !connected
                        && !in_flight_dials.contains(&peer)
                        && in_flight_dials.len() < MAX_DISCOVERY_DIALS
                    {
                        in_flight_dials.insert(peer);
                        if let Err(e) = swarm.dial(address) {
                            in_flight_dials.remove(&peer);
                            tracing::warn!(
                                "Failed to initiate dial to discovered peer {}: {:?}",
                                peer,
                                e
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        BootstrapBehaviourEvent::Identify(identify_event) => {
            if let identify::Event::Received { peer_id, info, .. } = identify_event {
                tracing::debug!(
                    "Identify from {}: protocols={:?}, agent={}, listen_addrs={:?}, observed_addr={}",
                    peer_id,
                    info.protocols,
                    info.agent_version,
                    info.listen_addrs,
                    info.observed_addr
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

                // `info.observed_addr` is OUR address as seen by the remote
                // (libp2p-identify stores a received `observed_addr` as an
                // observed address of the local node). Learn it unless the
                // operator fixed one via --advertise-host.
                if !advertise_fixed {
                    let observed = info.observed_addr.clone();
                    if !addr_is_unspecified(&observed) {
                        let mut own = own_advertised_addr.write().await;
                        *own = Some(observed.clone());
                        tracing::info!("Own observed address updated: {}", observed);
                    }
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

/// True if the multiaddr's IP component is unspecified (0.0.0.0 / ::).
fn addr_is_unspecified(addr: &Multiaddr) -> bool {
    addr.iter().any(|proto| match proto {
        libp2p::multiaddr::Protocol::Ip4(ip) => ip.is_unspecified(),
        libp2p::multiaddr::Protocol::Ip6(ip) => ip.is_unspecified(),
        _ => false,
    })
}

/// Rank one IP address for advertisement: public = 100, private = 50,
/// loopback = 25. Unspecified addresses (0.0.0.0 / ::) get no rank.
fn rank_ip(ip: std::net::IpAddr) -> Option<u8> {
    match ip {
        std::net::IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                return None;
            }
            if v4.is_loopback() {
                Some(25)
            } else if v4.octets()[0] == 10
                || (v4.octets()[0] == 192 && v4.octets()[1] == 168)
                || (v4.octets()[0] == 172 && (16..=31).contains(&v4.octets()[1]))
            {
                Some(50)
            } else {
                Some(100)
            }
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return None;
            }
            if v6.is_loopback() {
                Some(25)
            } else if v6.is_unique_local() || v6.is_unicast_link_local() {
                Some(50)
            } else {
                Some(100)
            }
        }
    }
}

/// Select the best external address from a list of multiaddrs.
///
/// Only unspecified addresses (0.0.0.0 / ::) are rejected. Loopback and
/// private addresses are kept but ranked lower (public > private > loopback),
/// so single-host 127.0.0.1 verification keeps working.
fn select_best_external_address(addrs: &[Multiaddr]) -> Option<Multiaddr> {
    let mut best: Option<(&Multiaddr, u8)> = None;

    for addr in addrs {
        let ip = addr.iter().find_map(|proto| match proto {
            libp2p::multiaddr::Protocol::Ip4(ip) => Some(std::net::IpAddr::V4(ip)),
            libp2p::multiaddr::Protocol::Ip6(ip) => Some(std::net::IpAddr::V6(ip)),
            _ => None,
        });

        let Some(score) = ip.and_then(rank_ip) else {
            continue;
        };

        if best.is_none_or(|(_, best_score)| score > best_score) {
            best = Some((addr, score));
        }
    }

    best.map(|(addr, _)| (*addr).clone())
}
