//! Relay service: a second swarm per node.
//!
//! Every node runs a dedicated relay-service swarm on its own `std::thread`
//! with its own multi-thread tokio runtime (the same event-loop pattern as
//! the client node). The relay swarm exists to serve inbound reservations
//! and circuits — it runs no kad and no gossipsub.
//!
//! The relay swarm owns its own persisted ed25519 keypair at
//! `<data-dir>/relay_keypair.bin`, so the relay PeerId is stable across
//! restarts. The client swarm keeps its (ephemeral) identity — see
//! [`crate::p2p::P2PNode`].

use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use libp2p::core::multiaddr::{Multiaddr, Protocol};
use libp2p::core::transport::{Boxed, Transport as LibP2PTransport};
use libp2p::core::upgrade as upgrade;
use libp2p::core::muxing::StreamMuxerBox;
use libp2p::identify;
use libp2p::identity::{self, Keypair};
use libp2p::noise;
use libp2p::ping;
use libp2p::relay;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::tcp;
use libp2p::yamux;
use libp2p::PeerId as LibP2PPeerId;
use std::os::unix::fs::OpenOptionsExt;
use zeroize::Zeroizing;
use futures::StreamExt;
use tracing::{debug, info, warn};

/// Default relay listen port (mirrors the CLI default of `--relay-port 8001`).
pub const DEFAULT_RELAY_PORT: u16 = 8001;

/// Configuration for the relay-service swarm.
#[derive(Debug, Clone)]
pub struct RelaySwarmConfig {
    /// Data directory; the relay keypair lives at `<data-dir>/relay_keypair.bin`.
    pub data_dir: PathBuf,
    /// Relay listen port.
    pub relay_port: u16,
    /// Host advertised in the relay multiaddr peers use to reach this relay.
    /// Defaults to loopback for local/testnet runs; set it to the node's
    /// reachable address for LAN/WAN deployments. Never an unspecified address.
    pub advertise_host: std::net::Ipv4Addr,
}

/// Behaviour set for the relay swarm: server-side relay + identify + ping.
#[derive(NetworkBehaviour)]
#[behaviour(out_event = "RelaySwarmEvent")]
struct RelaySwarmBehaviour {
    /// Relay server behaviour (inbound reservations and circuits)
    relay: relay::Behaviour,
    /// Identify protocol for peer identification
    identify: identify::Behaviour,
    /// Ping for keep-alive and latency measurement
    ping: ping::Behaviour,
}

/// Events from the relay swarm's behaviours.
#[derive(Debug)]
enum RelaySwarmEvent {
    Relay(relay::Event),
    Identify(Box<identify::Event>),
    Ping(ping::Event),
}

impl From<relay::Event> for RelaySwarmEvent {
    fn from(event: relay::Event) -> Self {
        RelaySwarmEvent::Relay(event)
    }
}

impl From<identify::Event> for RelaySwarmEvent {
    fn from(event: identify::Event) -> Self {
        RelaySwarmEvent::Identify(Box::new(event))
    }
}

impl From<ping::Event> for RelaySwarmEvent {
    fn from(event: ping::Event) -> Self {
        RelaySwarmEvent::Ping(event)
    }
}

/// Path of the persisted relay keypair.
pub fn relay_keypair_path(data_dir: &Path) -> PathBuf {
    data_dir.join("relay_keypair.bin")
}

/// Path of the persisted node P2P keypair.
pub fn node_keypair_path(data_dir: &Path) -> PathBuf {
    data_dir.join("node_keypair.bin")
}

/// Per-process counter for unique tmp keypair filenames, so concurrent
/// keypair creations (relay or node) in one process never collide on a tmp
/// name.
static KEYPAIR_TMP_COUNTER: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Load the persisted keypair, creating and persisting it on first start.
///
/// The file holds libp2p `Keypair::to_protobuf_encoding()` bytes. Creation is
/// atomic: write a `.{file_name}.tmp.<pid>.<counter>` sibling with
/// `create_new(true)` and mode 0600, `write_all` + `sync_all`, then
/// `hard_link` it onto the final path and flush the directory entry with a
/// `File::open` + `sync_all`. The tmp+fsync+hard_link sequence is what makes a
/// zero-length or
/// half-written final file unreachable from this code — a crashed write
/// leaves only the tmp file behind (and never a partially populated final
/// path). Read errors are NOT swallowed: only `ErrorKind::NotFound` falls
/// through to creation — any other read error (EACCES, EISDIR, …) is a hard
/// startup error, never a silent identity regeneration. Reads go through a
/// `zeroize::Zeroizing` buffer so the key material is zeroized at the boundary.
fn load_or_create_keypair(
    data_dir: &Path,
    file_name: &str,
    kind: &str,
    generator: impl Fn() -> Keypair,
) -> Result<Keypair, Box<dyn Error>> {
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join(file_name);

    match std::fs::read(&path) {
        Ok(bytes) => {
            let bytes = Zeroizing::new(bytes);
            let keypair = Keypair::from_protobuf_encoding(&bytes[..])
                .map_err(|e| format!("corrupt {kind} keypair at {}: {e}", path.display()))?;
            return Ok(keypair);
        }
        // Only a missing file means "first start"; anything else is fatal.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "failed to read {kind} keypair at {}: {}",
                path.display(),
                e
            )
            .into())
        }
    }

    let keypair = generator();
    let bytes = Zeroizing::new(keypair.to_protobuf_encoding()?);

    // Atomic create-if-absent with mode 0600 from creation: write a uniquely
    // named tmp sibling (pid + a per-process counter), fsync it, then
    // `hard_link` it onto the final path. `hard_link` is std-only,
    // same-filesystem, and creates exactly one winner; the loser gets
    // `AlreadyExists` and adopts the winner's file (the old
    // `create_new`+`AlreadyExists` guarantee, without the TOCTOU of
    // `path.exists()` + `rename`). No write-then-chmod window, no clobber, and
    // a crashed write never leaves a half-written `{file_name}` behind.
    use std::io::Write;
    use std::sync::atomic::Ordering;
    let tmp = data_dir.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        KEYPAIR_TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
    {
        Ok(f) => f,
        // Same-name stale tmp (only possible via pid reuse, since the counter
        // is per-process): remove it and retry the create exactly once.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp);
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
            {
                Ok(f) => f,
                Err(e) => {
                    return Err(format!(
                        "failed to create {kind} keypair tmp at {}: {}",
                        tmp.display(),
                        e
                    )
                    .into())
                }
            }
        }
        Err(e) => {
            return Err(format!(
                "failed to create {kind} keypair tmp at {}: {}",
                tmp.display(),
                e
            )
            .into())
        }
    };
    file.write_all(&bytes[..])?;
    file.sync_all()?;
    drop(file);

    // Atomically create the final path from the tmp: exactly one winner.
    match std::fs::hard_link(&tmp, &path) {
        Ok(()) => {
            // We are the single winner: drop our tmp (the final path is the
            // link that remains) and flush the directory entry so it is durable.
            let _ = std::fs::remove_file(&tmp);
            if let Err(e) = std::fs::File::open(data_dir).and_then(|d| d.sync_all()) {
                return Err(format!(
                    "failed to create {kind} keypair at {}: {}",
                    path.display(),
                    e
                )
                .into());
            }
            Ok(keypair)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // A concurrent first-start already won: drop our tmp and adopt the
            // winner's keypair instead of clobbering it.
            let _ = std::fs::remove_file(&tmp);
            let bytes = Zeroizing::new(std::fs::read(&path)?);
            Ok(Keypair::from_protobuf_encoding(&bytes[..])
                .map_err(|e| format!("corrupt {kind} keypair at {}: {e}", path.display()))?)
        }
        Err(e) => Err(format!(
            "failed to create {kind} keypair at {}: {}",
            path.display(),
            e
        )
        .into()),
    }
}

/// Load the persisted relay keypair, creating and persisting it on first
/// start. See [`load_or_create_keypair`] for the atomicity and fail-closed
/// guarantees.
pub fn load_or_create_relay_keypair(data_dir: &Path) -> Result<Keypair, Box<dyn Error>> {
    load_or_create_keypair(
        data_dir,
        "relay_keypair.bin",
        "relay",
        identity::Keypair::generate_ed25519,
    )
}

/// Load the persisted node P2P keypair, creating and persisting it on first
/// start. The file lives at `<data-dir>/node_keypair.bin`; see
/// [`load_or_create_keypair`] for the atomicity and fail-closed guarantees.
pub fn load_or_create_node_keypair(data_dir: &Path) -> Result<Keypair, Box<dyn Error>> {
    load_or_create_keypair(
        data_dir,
        "node_keypair.bin",
        "node",
        identity::Keypair::generate_ed25519,
    )
}

/// Load the persisted node P2P keypair, creating and persisting it on first
/// start with `generator` instead of a plain random keypair (e.g. the
/// relay-role vanity keypairs from [`crate::node_role`]). The file lives at
/// `<data-dir>/node_keypair.bin`; see [`load_or_create_keypair`] for the
/// atomicity and fail-closed guarantees.
pub fn load_or_create_node_keypair_with(
    data_dir: &Path,
    generator: impl Fn() -> Keypair,
) -> Result<Keypair, Box<dyn Error>> {
    load_or_create_keypair(data_dir, "node_keypair.bin", "node", generator)
}

/// Shared, observable state of the relay swarm (filled in by the event loop).
#[derive(Debug, Default)]
pub struct RelaySwarmState {
    /// The observed listen address (set once the first NewListenAddr arrives)
    pub listen_addr: Option<Multiaddr>,
    /// External address confirmed by autonat on the client swarm (Phase 4b).
    ///
    /// Set by the client node's autonat `ExternalAddrConfirmed` handler via the
    /// shared state, so the relay swarm's advertised address quality reflects
    /// the confirmed address. The relay swarm still sets `Status::Enable`
    /// explicitly at startup (Stage 8) — this only improves the advertised
    /// address, not the status.
    pub external_addr: Option<Multiaddr>,
    /// Peers whose reservations were accepted on the relay swarm
    pub reserved_peers: Vec<LibP2PPeerId>,
    /// `(src, dst)` circuit pairs accepted on the relay swarm
    pub circuits: Vec<(LibP2PPeerId, LibP2PPeerId)>,
}

/// Relay service: one per node, on its own thread + runtime.
pub struct RelayService {
    local_peer_id: LibP2PPeerId,
    /// Held only until `start()` hands a clone to the relay thread; taken and
    /// dropped afterwards so no extra copy of the key outlives startup.
    keypair: Option<Keypair>,
    config: RelaySwarmConfig,
    thread: Option<JoinHandle<()>>,
    /// Shared observable state of the relay swarm
    state: Arc<Mutex<RelaySwarmState>>,
    /// Set by `stop()`; the relay loop exits on its next tick.
    shutdown: Arc<std::sync::atomic::AtomicBool>,
}

impl RelayService {
    /// Create a RelayService, loading (or creating + persisting) the relay keypair.
    pub fn new(config: RelaySwarmConfig) -> Result<Self, Box<dyn Error>> {
        if config.advertise_host.is_unspecified() {
            return Err(format!(
                "relay advertise_host must not be an unspecified address (got {})",
                config.advertise_host
            )
            .into());
        }
        let keypair = load_or_create_relay_keypair(&config.data_dir)?;
        let local_peer_id = LibP2PPeerId::from(keypair.public());
        let state = Arc::new(Mutex::new(RelaySwarmState::default()));
        Ok(Self {
            local_peer_id,
            keypair: Some(keypair),
            config,
            thread: None,
            state,
            shutdown: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// The observed listen address (set once the listen address is observed).
    ///
    /// This is the authoritative address for the running relay swarm — use it
    /// instead of `relay_multiaddr()` when the service was started with an
    /// ephemeral port.
    pub fn observed_listen_addr(&self) -> Option<Multiaddr> {
        self.state.lock().ok()?.listen_addr.clone()
    }

    /// The shared observable state of the relay swarm.
    ///
    /// The client node writes the autonat-confirmed external address into it
    /// (via [`RelaySwarmState::external_addr`]) so the relay swarm's advertised
    /// address quality reflects the confirmed address.
    pub fn shared_state(&self) -> Arc<Mutex<RelaySwarmState>> {
        Arc::clone(&self.state)
    }

    /// The autonat-confirmed external address recorded into the shared state.
    pub fn external_addr(&self) -> Option<Multiaddr> {
        self.state.lock().ok()?.external_addr.clone()
    }

    /// Peers whose reservations were accepted on the relay swarm.
    pub fn reserved_peers(&self) -> Vec<LibP2PPeerId> {
        self.state.lock().map(|s| s.reserved_peers.clone()).unwrap_or_default()
    }

    /// `(src, dst)` circuit pairs accepted on the relay swarm.
    pub fn circuits(&self) -> Vec<(LibP2PPeerId, LibP2PPeerId)> {
        self.state.lock().map(|s| s.circuits.clone()).unwrap_or_default()
    }

    /// The relay PeerId (stable across restarts).
    pub fn peer_id(&self) -> LibP2PPeerId {
        self.local_peer_id
    }

    /// The data directory holding the relay keypair.
    pub fn data_dir(&self) -> &Path {
        &self.config.data_dir
    }

    /// The relay listen port.
    pub fn relay_port(&self) -> u16 {
        self.config.relay_port
    }

    /// Path of the persisted relay keypair.
    pub fn keypair_path(&self) -> PathBuf {
        relay_keypair_path(&self.config.data_dir)
    }

    /// The relay multiaddr peers use to find this node's relay:
    /// `/ip4/<advertise_host>/tcp/<relay-port>/p2p/<relay-peer-id>`.
    pub fn relay_multiaddr(&self) -> Multiaddr {
        Multiaddr::empty()
            .with(Protocol::Ip4(self.config.advertise_host))
            .with(Protocol::Tcp(self.config.relay_port))
            .with(Protocol::P2p(self.local_peer_id))
    }

    /// Spawn the relay swarm on its own `std::thread` with its own multi-thread
    /// tokio runtime (the reference event-loop pattern).
    ///
    /// Returns immediately; the readiness line is emitted inside the thread once
    /// the listen address is observed.
    pub fn start(&mut self) -> Result<(), Box<dyn Error>> {
        if self.thread.is_some() {
            return Ok(());
        }
        let peer_id = self.local_peer_id;
        let keypair = self
            .keypair
            .take()
            .ok_or("relay service already started and its keypair consumed")?;
        let port = self.config.relay_port;
        let advertise_host = self.config.advertise_host;
        let shutdown = Arc::clone(&self.shutdown);
        let state = Arc::clone(&self.state);
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("Failed to create runtime for relay swarm");
            rt.block_on(relay_swarm_loop(
                peer_id,
                keypair,
                port,
                advertise_host,
                shutdown,
                state,
            ));
        });
        self.thread = Some(handle);
        Ok(())
    }

    /// Stop the relay swarm and release its thread and port.
    ///
    /// Signals the loop to exit, then joins the thread. Safe to call when the
    /// service was never started.
    pub fn stop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RelayService {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The relay swarm event loop: own thread, own multi-thread runtime.
async fn relay_swarm_loop(
    peer_id: LibP2PPeerId,
    keypair: Keypair,
    port: u16,
    advertise_host: std::net::Ipv4Addr,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    state: Arc<Mutex<RelaySwarmState>>,
) {
    let noise = match noise::Config::new(&keypair) {
        Ok(n) => n,
        Err(e) => {
            warn!("Relay service: failed to build noise config: {e}");
            return;
        }
    };

    let tcp = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true));
    let transport: Boxed<(LibP2PPeerId, StreamMuxerBox)> = tcp
        .upgrade(upgrade::Version::V1)
        .authenticate(noise)
        .multiplex(yamux::Config::default())
        .timeout(Duration::from_secs(20))
        .boxed();

    let identify = identify::Behaviour::new(identify::Config::new(
        "/qudag/2.0.0".to_string(),
        keypair.public(),
    ));
    let ping = ping::Behaviour::new(ping::Config::new());
    let relay = relay::Behaviour::new(peer_id, relay::Config::default());
    let behaviour = RelaySwarmBehaviour {
        relay,
        identify,
        ping,
    };

    let mut swarm = libp2p::Swarm::new(
        transport,
        behaviour,
        peer_id,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(3600)),
    );

    let listen_addr: Multiaddr = match format!("/ip4/0.0.0.0/tcp/{}", port).parse() {
        Ok(a) => a,
        Err(e) => {
            warn!("Relay service: invalid listen addr /ip4/0.0.0.0/tcp/{}: {}", port, e);
            return;
        }
    };

    if let Err(e) = swarm.listen_on(listen_addr.clone()) {
        warn!("Relay service: listen_on({}) failed: {}", listen_addr, e);
        return;
    }

    // Wait for the observed listen address, then advertise it and enable the
    // relay status — the advertisement must not depend on autonat confirmation
    // (that is exactly why the old relay was inert).
    let mut ready = false;
    loop {
        // Check the shutdown flag at the top of every iteration: a fresh
        // sleep future is created each loop, so a busy event stream would
        // otherwise always win the select and `stop()` would join forever.
        if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
            info!("relay swarm shutting down on request");
            break;
        }
        let event = tokio::select! {
            maybe_event = swarm.next() => match maybe_event {
                Some(event) => event,
                None => break,
            },
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                    info!("relay swarm shutting down on request");
                    break;
                }
                continue;
            }
        };
        match event {
                SwarmEvent::NewListenAddr { address, .. } => {
                    if !ready {
                        ready = true;
                        if let Ok(mut s) = state.lock() {
                            s.listen_addr = Some(address.clone());
                        }
                        // Advertise the configured host, never an unspecified
                        // (0.0.0.0 / ::) listen address.
                        let advertised = Multiaddr::empty()
                            .with(Protocol::Ip4(advertise_host))
                            .with(Protocol::Tcp(port));
                        swarm.add_external_address(advertised);
                        swarm.behaviour_mut().relay.set_status(Some(relay::Status::Enable));
                        info!("relay swarm listening on {} {}", address, peer_id);
                    }
                }
                SwarmEvent::Behaviour(RelaySwarmEvent::Relay(event)) => {
                    match event {
                        relay::Event::ReservationReqAccepted { src_peer_id, .. } => {
                            if let Ok(mut s) = state.lock() {
                                if !s.reserved_peers.contains(&src_peer_id) {
                                    s.reserved_peers.push(src_peer_id);
                                }
                            }
                        }
                        relay::Event::ReservationClosed { src_peer_id }
                        | relay::Event::ReservationTimedOut { src_peer_id, .. } => {
                            if let Ok(mut s) = state.lock() {
                                s.reserved_peers.retain(|p| *p != src_peer_id);
                            }
                        }
                        relay::Event::CircuitReqAccepted {
                            src_peer_id,
                            dst_peer_id,
                        } => {
                            if let Ok(mut s) = state.lock() {
                                if !s.circuits.contains(&(src_peer_id, dst_peer_id)) {
                                    s.circuits.push((src_peer_id, dst_peer_id));
                                }
                            }
                        }
                        relay::Event::CircuitClosed {
                            src_peer_id,
                            dst_peer_id,
                            ..
                        } => {
                            if let Ok(mut s) = state.lock() {
                                s.circuits.retain(|(src, dst)| *src != src_peer_id || *dst != dst_peer_id);
                            }
                        }
                        _ => {}
                    }
                    handle_relay_swarm_event(event);
                }
                SwarmEvent::Behaviour(RelaySwarmEvent::Identify(event)) => {
                    if let identify::Event::Received { peer_id, info, .. } = event.as_ref() {
                        debug!("Relay swarm identified peer {}: {} protocols", peer_id, info.protocols.len());
                    }
                },
                SwarmEvent::Behaviour(RelaySwarmEvent::Ping(event)) => {
                    debug!("Relay swarm ping to {}: {:?}", event.peer, event.result);
                }
                _ => {}
        }
    }
}

/// Log relay-swarm events (the service's own reservations/circuits).
fn handle_relay_swarm_event(event: relay::Event) {
    match event {
        relay::Event::ReservationReqAccepted {
            src_peer_id,
            renewed,
        } => {
            info!("Relay swarm: reservation accepted from {} (renewed={})", src_peer_id, renewed);
        }
        relay::Event::ReservationReqDenied { src_peer_id, .. } => {
            debug!("Relay swarm: reservation denied to {}", src_peer_id);
        }
        #[allow(deprecated)]
        relay::Event::ReservationReqAcceptFailed { src_peer_id, .. } => {
            debug!("Relay swarm: reservation accept failed for {}", src_peer_id);
        }
        relay::Event::ReservationTimedOut { src_peer_id, .. } => {
            debug!("Relay swarm: reservation timed out for {}", src_peer_id);
        }
        relay::Event::ReservationClosed { src_peer_id } => {
            debug!("Relay swarm: reservation closed for {}", src_peer_id);
        }
        relay::Event::CircuitReqAccepted {
            src_peer_id,
            dst_peer_id,
        } => {
            info!("Relay swarm: circuit accepted from {} to {}", src_peer_id, dst_peer_id);
        }
        relay::Event::CircuitReqDenied {
            src_peer_id,
            dst_peer_id,
            ..
        } => {
            debug!("Relay swarm: circuit denied from {} to {}", src_peer_id, dst_peer_id);
        }
        #[allow(deprecated)]
        relay::Event::CircuitReqAcceptFailed {
            src_peer_id,
            dst_peer_id,
            ..
        } => {
            debug!("Relay swarm: circuit accept failed {} -> {}", src_peer_id, dst_peer_id);
        }
        relay::Event::CircuitClosed {
            src_peer_id,
            dst_peer_id,
            error,
        } => {
            match error {
                Some(e) => debug!(
                    "Relay swarm: circuit closed {} -> {} ({})",
                    src_peer_id, dst_peer_id, e
                ),
                None => debug!("Relay swarm: circuit closed {} -> {}", src_peer_id, dst_peer_id),
            }
        }
        relay::Event::StatusChanged { status } => {
            info!("Relay swarm: advertisement status changed to {:?}", status);
        }
        #[allow(deprecated)]
        relay::Event::ReservationReqDenyFailed { src_peer_id, .. } => {
            debug!("Relay swarm: reservation deny failed for {}", src_peer_id);
        }
        #[allow(deprecated)]
        relay::Event::CircuitReqDenyFailed {
            src_peer_id,
            dst_peer_id,
            ..
        } => {
            debug!("Relay swarm: circuit deny failed {} -> {}", src_peer_id, dst_peer_id);
        }
        #[allow(deprecated)]
        relay::Event::CircuitReqOutboundConnectFailed {
            src_peer_id,
            dst_peer_id,
            ..
        } => {
            debug!("Relay swarm: outbound connect failed {} -> {}", src_peer_id, dst_peer_id);
        }
    }
}
