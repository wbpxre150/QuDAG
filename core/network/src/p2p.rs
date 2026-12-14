use either::Either;
use libp2p::{
    autonat,
    core::{
        multiaddr::{Multiaddr, Protocol},
        transport::{Boxed, MemoryTransport, Transport as LibP2PTransport},
        upgrade::{self},
    },
    dcutr,
    gossipsub::{
        self, Config as GossipsubConfig, ConfigBuilder as GossipsubConfigBuilder, IdentTopic,
        MessageAuthenticity, ValidationMode,
    },
    identify::{self},
    identity::{self, Keypair},
    kad::{self, store::RecordStore, QueryResult},
    mdns::{self},
    noise,
    ping::{self},
    relay,
    request_response::{self, ProtocolSupport},
    swarm::{behaviour::toggle::Toggle, NetworkBehaviour, SwarmEvent},
    tcp, websocket, yamux, PeerId as LibP2PPeerId, StreamProtocol,
};
use void;

use crate::node_role::NodeRole;

/// Combined network behaviour event
#[derive(Debug)]
pub enum NetworkBehaviourEvent {
    Kademlia(kad::Event),
    Gossipsub(gossipsub::Event),
    Mdns(mdns::Event),
    Ping(ping::Event),
    /// Boxed: `identify::Event` is several times larger than the other events
    Identify(Box<identify::Event>),
    Relay(relay::Event),
    RelayClient(relay::client::Event),
    Dcutr(dcutr::Event),
    RequestResponse(request_response::Event<QuDagRequest, QuDagResponse>),
    /// Autonat behaviour (Phase 4b)
    Autonat(autonat::Event),
}

// Implement From traits for all event types
impl From<kad::Event> for NetworkBehaviourEvent {
    fn from(event: kad::Event) -> Self {
        NetworkBehaviourEvent::Kademlia(event)
    }
}

impl From<gossipsub::Event> for NetworkBehaviourEvent {
    fn from(event: gossipsub::Event) -> Self {
        NetworkBehaviourEvent::Gossipsub(event)
    }
}

impl From<mdns::Event> for NetworkBehaviourEvent {
    fn from(event: mdns::Event) -> Self {
        NetworkBehaviourEvent::Mdns(event)
    }
}

// Handle Toggle<T> event conversion for MDNS
impl From<Either<mdns::Event, void::Void>> for NetworkBehaviourEvent {
    fn from(event: Either<mdns::Event, void::Void>) -> Self {
        match event {
            Either::Left(mdns_event) => NetworkBehaviourEvent::Mdns(mdns_event),
            Either::Right(void) => match void {},
        }
    }
}

// Handle Toggle<T> event conversion for AUTONAT
impl From<Either<autonat::Event, void::Void>> for NetworkBehaviourEvent {
    fn from(event: Either<autonat::Event, void::Void>) -> Self {
        match event {
            Either::Left(autonat_event) => NetworkBehaviourEvent::Autonat(autonat_event),
            Either::Right(void) => match void {},
        }
    }
}

impl From<autonat::Event> for NetworkBehaviourEvent {
    fn from(event: autonat::Event) -> Self {
        NetworkBehaviourEvent::Autonat(event)
    }
}

impl From<ping::Event> for NetworkBehaviourEvent {
    fn from(event: ping::Event) -> Self {
        NetworkBehaviourEvent::Ping(event)
    }
}

impl From<identify::Event> for NetworkBehaviourEvent {
    fn from(event: identify::Event) -> Self {
        NetworkBehaviourEvent::Identify(Box::new(event))
    }
}

impl From<relay::Event> for NetworkBehaviourEvent {
    fn from(event: relay::Event) -> Self {
        NetworkBehaviourEvent::Relay(event)
    }
}

impl From<relay::client::Event> for NetworkBehaviourEvent {
    fn from(event: relay::client::Event) -> Self {
        NetworkBehaviourEvent::RelayClient(event)
    }
}

impl From<dcutr::Event> for NetworkBehaviourEvent {
    fn from(event: dcutr::Event) -> Self {
        NetworkBehaviourEvent::Dcutr(event)
    }
}

impl From<request_response::Event<QuDagRequest, QuDagResponse>> for NetworkBehaviourEvent {
    fn from(event: request_response::Event<QuDagRequest, QuDagResponse>) -> Self {
        NetworkBehaviourEvent::RequestResponse(event)
    }
}

use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use futures::{channel::oneshot, prelude::*};
use rand::{thread_rng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    error::Error,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, Mutex};
use tracing::{debug, info, warn};

use crate::dht_validation::{ValidationConfig, ValidatingRecordStore};
use crate::routing::Router;
use crate::onion::cells::{
    DataBeginPayload, DataEndPayload, DataFragmentPayload, DataSinglePayload, RelayCommand,
    RelayPayload,
};
use crate::onion::circuit_builder::encrypt_layer;
use crate::onion::{
    decode_onion_key, encode_onion_key, Cell, CellCommand, CellReceptionManager, CircuitBuilder,
    CircuitManager, DirectoryClient, ExitNode, FragmentType, MLKEMOnionRouter,
    MessageFragmenter, RelayHandler,
};
// Optimization features disabled for initial release
// use crate::optimized::message_chunking::{MessageChunker, ChunkerConfig, ChunkedMessage};
use crate::types::{MessagePriority, NetworkMessage};
use crate::connection::{ConnectionManager, EvictionResult};
use crate::relay_service::RelaySwarmState;

/// Response channel for a DHT put query
type DhtPutResponse = oneshot::Sender<Result<(), Box<dyn Error + Send + Sync>>>;

/// Response channel for a DHT get query
type DhtGetResponse = oneshot::Sender<Result<Option<Vec<u8>>, Box<dyn Error + Send + Sync>>>;

/// Configuration for the P2P network node
#[derive(Debug, Clone)]
pub struct NetworkConfig {
    /// Local listening addresses
    pub listen_addrs: Vec<String>,
    /// Bootstrap peer addresses
    pub bootstrap_peers: Vec<String>,
    /// Connection timeout
    pub timeout: Duration,
    /// Maximum number of concurrent connections
    pub max_connections: usize,
    /// Traffic obfuscation key
    pub obfuscation_key: [u8; 32],
    /// Enable MDNS for local peer discovery
    pub enable_mdns: bool,
    /// Enable relay for NAT traversal
    pub enable_relay: bool,
    /// Enable QUIC transport
    pub enable_quic: bool,
    /// Enable WebSocket transport
    pub enable_websocket: bool,
    /// Gossipsub configuration
    pub gossipsub_config: Option<GossipsubConfig>,
    /// Kademlia replication factor
    pub kad_replication_factor: usize,
    /// Enable DHT validation (store-level record integrity and ownership)
    pub enable_dht_validation: bool,
    /// Strict DHT validation: reject records that fail validation (vs. warn and accept)
    pub strict_dht_validation: bool,
    /// Maximum DHT record size in bytes
    pub max_dht_record_size: usize,
    /// Quorum applied to DHT puts on the publish path. Defaults to
    /// [`kad::Quorum::Majority`]; at publish time it is translated into a
    /// majority of *DHT-capable* (identify-verified, connected) peers,
    /// floored at 2 (see `effective_put_quorum` and `dht_quorum_peer_count`),
    /// so the default quorum must not be satisfied by a single peer. The
    /// quorum counts put *acks*, not stores: under `StoreInserts::FilterBoth`
    /// the remote ack is unconditional, so a satisfied quorum only means that
    /// many peers accepted the put message — durability still rests on the
    /// remote read-back.
    pub dht_put_quorum: kad::Quorum,
    /// Bootstrap server URLs (e.g. http://127.0.0.1:8080)
    ///
    /// Peers are fetched from these servers at startup and added to Kademlia
    /// and dialed explicitly. Fail-closed by default (see `bootstrap_fail_open`).
    pub bootstrap_servers: Vec<String>,
    /// ML-DSA public keys (raw bytes) that bootstrap servers must sign with
    pub bootstrap_server_keys: Vec<Vec<u8>>,
    /// Dev-only opt-out of fail-closed behavior: when true, a failed bootstrap
    /// fetch does not abort startup (empty list is used instead).
    /// Defaults to **false** — fail closed.
    pub bootstrap_fail_open: bool,
    /// Relay-service swarm listen port (the second swarm every node runs).
    /// Defaults to 8001.
    pub relay_port: u16,
    /// PeerId of the node's relay swarm (its own persisted identity), when the
    /// relay service is running alongside this client node.
    pub relay_peer_id: Option<LibP2PPeerId>,
    /// Enable the autonat behaviour in the client swarm (default true).
    pub enable_autonat: bool,
    /// Shared state of the node's relay swarm (second swarm), when it is
    /// running alongside this client node. The client node writes the
    /// autonat-confirmed external address into [`RelaySwarmState::external_addr`]
    /// so the relay swarm's advertised address reflects the confirmed address.
    pub relay_state: Option<Arc<std::sync::Mutex<RelaySwarmState>>>,
    /// Data directory. When set, the node's own P2P identity is persisted at
    /// `<data-dir>/node_keypair.bin` (stable PeerId across restarts, with the
    /// same discipline as the relay keypair). When `None` (the default), the
    /// identity is ephemeral — e.g. the attach-mode client behind
    /// `address register`/`resolve`.
    pub data_dir: Option<std::path::PathBuf>,
    /// Maximum inbound `PutRecord` puts per minute per peer (token bucket).
    /// Defaults to 30. The flood is bounded; records from over-budget peers
    /// are logged and not worth keeping against the store.
    pub max_inbound_puts_per_minute: u32,
    /// Node role: client (regular identity) or relay (vanity-prefixed
    /// PeerID identity). Defaults to [`NodeRole::Client`].
    pub node_role: NodeRole,
    /// Testnet mode for relay key generation: use the 1-byte "R" prefix
    /// instead of the 2-byte "RL" prefix (instant vs ~10-15 s). Only
    /// meaningful when `node_role` is [`NodeRole::Relay`].
    pub testnet: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        let mut key = [0u8; 32];
        thread_rng().fill_bytes(&mut key);

        Self {
            listen_addrs: vec![
                "/ip4/0.0.0.0/tcp/0".to_string(),
                "/ip6/::/tcp/0".to_string(),
            ],
            bootstrap_peers: vec![],
            timeout: Duration::from_secs(20),
            max_connections: 50,
            obfuscation_key: key,
            enable_mdns: true,
            enable_relay: true,
            enable_quic: false,
            enable_websocket: true,
            gossipsub_config: None,
            kad_replication_factor: 7,
            enable_dht_validation: true,
            strict_dht_validation: true,
            max_dht_record_size: 10_000,
            dht_put_quorum: kad::Quorum::Majority,
            bootstrap_servers: vec![],
            bootstrap_server_keys: vec![],
            bootstrap_fail_open: false,
            relay_port: crate::relay_service::DEFAULT_RELAY_PORT,
            relay_peer_id: None,
            enable_autonat: true,
            relay_state: None,
            data_dir: None,
            max_inbound_puts_per_minute: 30,
            node_role: NodeRole::default(),
            testnet: false,
        }
    }
}

/// Maximum number of relays this node will hold reservations on.
const MAX_RESERVED_RELAYS: usize = 4;

/// Request-response protocol for custom messages
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuDagRequest {
    /// Generic message with payload
    Message {
        request_id: String,
        payload: Vec<u8>,
    },
    /// Onion routing cell carried over the request-response protocol (Phase 3a)
    OnionMessage(Vec<u8>),
    /// Onion key exchange payload (Phase 3b):
    /// `[4-byte BE node id length][node id bytes][4-byte BE key length][ML-KEM public key]`.
    OnionKey(Vec<u8>),
}

impl QuDagRequest {
    /// Returns the request id; onion cells carry none, so a fresh id is synthesized.
    pub fn request_id(&self) -> String {
        match self {
            QuDagRequest::Message { request_id, .. } => request_id.clone(),
            QuDagRequest::OnionMessage(_) => format!("onion:{}", uuid::Uuid::new_v4()),
            QuDagRequest::OnionKey(_) => format!("onionkey:{}", uuid::Uuid::new_v4()),
        }
    }

    /// Returns the raw payload bytes of the request.
    pub fn payload(&self) -> &[u8] {
        match self {
            QuDagRequest::Message { payload, .. } => payload,
            QuDagRequest::OnionMessage(payload) => payload,
            QuDagRequest::OnionKey(payload) => payload,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuDagResponse {
    /// Generic response with payload
    Message {
        request_id: String,
        payload: Vec<u8>,
    },
    /// Success acknowledgement with an optional payload
    Success(Vec<u8>),
}

/// Combined network behaviour for the P2P node
#[derive(NetworkBehaviour)]
#[behaviour(out_event = "NetworkBehaviourEvent")]
pub struct NetworkBehaviourImpl {
    /// Kademlia DHT for peer discovery and content routing
    pub kademlia: kad::Behaviour<ValidatingRecordStore>,
    /// Gossipsub for pub/sub messaging
    pub gossipsub: gossipsub::Behaviour,
    /// MDNS for local peer discovery
    pub mdns: Toggle<mdns::tokio::Behaviour>,
    /// Ping for keep-alive and latency measurement
    pub ping: ping::Behaviour,
    /// Identify protocol for peer identification
    pub identify: identify::Behaviour,
    /// Relay for NAT traversal
    pub relay: relay::Behaviour,
    /// Relay client behaviour: outbound reservations/circuits (`/p2p-circuit`)
    pub relay_client: relay::client::Behaviour,
    /// Direct connection upgrade through relay
    pub dcutr: dcutr::Behaviour,
    /// Autonat for NAT traversal status confirmation (Phase 4b)
    pub autonat: Toggle<autonat::Behaviour>,
    /// Request-response protocol for custom messages
    pub request_response: request_response::cbor::Behaviour<QuDagRequest, QuDagResponse>,
}

/// Commands that can be sent to the P2P node
#[derive(Debug)]
pub enum P2PCommand {
    /// Subscribe to a gossipsub topic
    Subscribe {
        topic: String,
        response: oneshot::Sender<Result<(), Box<dyn Error + Send + Sync>>>,
    },
    /// Unsubscribe from a gossipsub topic
    Unsubscribe {
        topic: String,
        response: oneshot::Sender<Result<(), Box<dyn Error + Send + Sync>>>,
    },
    /// Publish a message to a topic
    Publish {
        topic: String,
        data: Vec<u8>,
        response: oneshot::Sender<Result<(), Box<dyn Error + Send + Sync>>>,
    },
    /// Send a request to a peer
    SendRequest {
        peer_id: LibP2PPeerId,
        request: QuDagRequest,
        response: oneshot::Sender<Result<QuDagResponse, Box<dyn Error + Send + Sync>>>,
    },
    /// Send an onion cell to a peer
    SendOnionMessage {
        peer_id: LibP2PPeerId,
        cell: Cell,
        response: oneshot::Sender<Result<(), Box<dyn Error + Send + Sync>>>,
    },
    /// Dial a peer
    Dial {
        addr: Multiaddr,
        response: oneshot::Sender<Result<(), Box<dyn Error + Send + Sync>>>,
    },
    /// Get connected peers
    GetConnectedPeers {
        response: oneshot::Sender<Vec<LibP2PPeerId>>,
    },
    /// Get local peer ID
    GetLocalPeerId {
        response: oneshot::Sender<LibP2PPeerId>,
    },
    /// Get listeners
    GetListeners {
        response: oneshot::Sender<Vec<Multiaddr>>,
    },
    /// Get the number of inbound puts denied by the per-peer rate limiter
    GetInboundPutDenials {
        response: oneshot::Sender<u64>,
    },
    /// Add a peer address to the Kademlia routing table
    AddAddress {
        peer_id: LibP2PPeerId,
        addr: Multiaddr,
        response: DhtPutResponse,
    },
    /// Store a value in the Kademlia DHT
    DhtPut {
        key: Vec<u8>,
        value: Vec<u8>,
        response: DhtPutResponse,
    },
    /// Retrieve a value from the Kademlia DHT
    DhtGet {
        key: Vec<u8>,
        response: DhtGetResponse,
    },
    /// Retrieve a value from the Kademlia DHT with remote-only resolution
    DhtGetRemote {
        key: Vec<u8>,
        response: DhtGetResponse,
    },
    /// Remove a value from the Kademlia DHT
    DhtRemove {
        key: Vec<u8>,
        response: DhtPutResponse,
    },
    /// Build a circuit over onion cells via the live directory (Phase 3b)
    BuildOnionCircuit {
        hops: usize,
        response: oneshot::Sender<Result<u64, Box<dyn Error + Send + Sync>>>,
    },
    /// Build a circuit over onion cells whose exit is the target peer (Phase 3b)
    BuildOnionCircuitToPeer {
        target: LibP2PPeerId,
        hops: usize,
        response: oneshot::Sender<Result<u64, Box<dyn Error + Send + Sync>>>,
    },
    /// List the node ids currently in the live onion directory (Phase 3b)
    GetDirectoryNodes {
        response: oneshot::Sender<Vec<Vec<u8>>>,
    },
    /// Get the hop ids of a built circuit (Phase 3b)
    GetCircuitHops {
        circuit_id: u64,
        response: oneshot::Sender<Result<Vec<Vec<u8>>, String>>,
    },
    /// Send a payload through an established circuit, fragmenting it into
    /// cells when it exceeds FRAGMENT_PAYLOAD_SIZE (Phase 3c)
    SendOnionPayload {
        circuit_id: u64,
        payload: Vec<u8>,
        response: oneshot::Sender<Result<(), Box<dyn Error + Send + Sync>>>,
    },
    /// Evict the least-valuable DHT connections to make room (Phase 4b)
    EvictDhtConnections {
        needed_slots: usize,
        response: oneshot::Sender<EvictionResult>,
    },
}
/// Events emitted by the P2P network
#[derive(Debug)]
pub enum P2PEvent {
    /// New peer discovered
    PeerDiscovered(LibP2PPeerId),
    /// Peer connection established
    PeerConnected(LibP2PPeerId),
    /// Peer disconnected
    PeerDisconnected(LibP2PPeerId),
    /// Message received via gossipsub
    MessageReceived {
        peer_id: LibP2PPeerId,
        topic: String,
        data: Vec<u8>,
    },
    /// Request received
    RequestReceived {
        peer_id: LibP2PPeerId,
        request: QuDagRequest,
        channel: oneshot::Sender<QuDagResponse>,
    },
    /// Response received
    ResponseReceived {
        peer_id: LibP2PPeerId,
        response: QuDagResponse,
    },
    /// Onion cell received
    OnionMessageReceived {
        peer_id: LibP2PPeerId,
        cell: Cell,
    },
    /// Onion payload delivered locally at the exit hop (Phase 3c)
    OnionMessageDelivered {
        peer_id: LibP2PPeerId,
        payload: Vec<u8>,
    },
    /// Routing table updated
    RoutingTableUpdated,
    /// Relay circuit accepted (server side) for a pair of peers
    RelayCircuitOpened {
        src_peer_id: LibP2PPeerId,
        dst_peer_id: LibP2PPeerId,
    },
}

/// Bookkeeping for an active relay circuit.
#[derive(Debug, Clone)]
pub struct CircuitInfo {
    /// When the circuit was accepted (server side)
    pub connected_at: Instant,
}
/// Main P2P network node implementation
pub struct P2PNode {
    /// Local peer ID
    local_peer_id: LibP2PPeerId,
    /// Swarm instance
    swarm: libp2p::Swarm<NetworkBehaviourImpl>,
    /// Router for message routing  
    router: Router,
    /// Traffic obfuscation cipher
    cipher: ChaCha20Poly1305,
    /// Event channel sender
    event_tx: mpsc::UnboundedSender<P2PEvent>,
    /// Command channel receiver
    command_rx: mpsc::UnboundedReceiver<P2PCommand>,
    /// Connected peers
    connected_peers: HashSet<LibP2PPeerId>,
    /// Connected peers that identified as advertising the Kademlia
    /// protocol — the only peers that can ack a DHT put. Relay swarms are
    /// connected but do not advertise the Kademlia protocol, so they never
    /// enter this set and cannot inflate the publish quorum.
    dht_capable_peers: HashSet<LibP2PPeerId>,
    /// Pending requests
    pending_requests: HashMap<String, oneshot::Sender<QuDagResponse>>,
    /// Pending DHT put queries awaiting confirmation
    pending_dht_puts: HashMap<kad::QueryId, DhtPutResponse>,
    /// Pending DHT get queries awaiting results
    pending_dht_gets: HashMap<kad::QueryId, DhtGetResponse>,
    /// Pending remote-only DHT get queries awaiting results
    pending_dht_remote_gets: HashMap<kad::QueryId, DhtGetResponse>,
    /// Metrics recorder
    #[allow(dead_code)]
    metrics: Option<()>, // TODO: Use proper metrics type
    /// Network configuration
    config: NetworkConfig,
    /// Shared cell reception manager for onion cells
    cell_reception: Arc<CellReceptionManager>,
    /// Live onion directory (shared by the router, the circuit builder and the
    /// OnionKey exchange)
    directory: Arc<DirectoryClient>,
    /// Circuit manager for onion circuit bookkeeping (shared with the builder)
    circuit_manager: Arc<tokio::sync::Mutex<CircuitManager>>,
    /// ML-KEM onion router (owns the node's ML-KEM-768 keypair)
    onion_router: MLKEMOnionRouter,
    /// Client-side circuit builder (owns cell waits; sends via the handle)
    circuit_builder: Arc<CircuitBuilder>,
    /// Relay handler (owns per-circuit hop state; CREATE/EXTEND/RELAY)
    relay_handler: Arc<RelayHandler>,
    /// Background task periodically sweeping idle relay circuits.
    relay_sweep_handle: Option<tokio::task::JoinHandle<()>>,
    /// Bounds concurrent relay-handler tasks so a cell flood cannot spawn
    /// unbounded work on the event loop.
    cell_task_permits: Arc<tokio::sync::Semaphore>,
    /// Pending app-layer response forwarders: id -> the real inbound channel.
    pending_app_responses: HashMap<u64, request_response::ResponseChannel<QuDagResponse>>,
    /// Forwarder channel sender (spawned tasks forward app answers here)
    app_response_forwarder_tx: mpsc::UnboundedSender<(u64, QuDagResponse)>,
    /// Reaps pending inbound-response entries whose app-side wait timed out.
    app_response_reap_tx: mpsc::UnboundedSender<u64>,
    app_response_reap_rx: mpsc::UnboundedReceiver<u64>,
    /// Receiver of the forwarded app-layer answers
    app_response_forwarder_rx: mpsc::UnboundedReceiver<(u64, QuDagResponse)>,
    /// Monotonic id for the pending app-response map
    next_app_response_id: u64,
    /// Active reservations (server side): relay peer -> accepted at
    active_reservations: HashMap<LibP2PPeerId, Instant>,
    /// Active circuits (server side): (src, dst) -> circuit info
    active_circuits: HashMap<(LibP2PPeerId, LibP2PPeerId), CircuitInfo>,
    /// Relay swarms we have already reserved a circuit on (client side)
    reserved_relay_peers: HashSet<LibP2PPeerId>,
    /// Per-peer inbound PutRecord token-bucket rate limiter
    inbound_put_limiter: crate::rate_limit::PerPeerPutRateLimiter,
    /// Connection manager owning the (extended) tested pool (Phase 4b)
    connection_manager: ConnectionManager,
    // Message chunker for large messages (disabled for initial release)
    // message_chunker: MessageChunker,
}

/// Handle for sending commands to the P2P node
#[derive(Clone)]
pub struct P2PHandle {
    /// Command channel sender
    command_tx: mpsc::UnboundedSender<P2PCommand>,
    /// Event channel receiver (cloned for each handle)
    event_rx: Arc<Mutex<mpsc::UnboundedReceiver<P2PEvent>>>,
    /// Shared cell reception manager
    cell_reception: Arc<CellReceptionManager>,
}

impl P2PHandle {
    /// Get the shared cell reception manager
    pub fn cell_reception(&self) -> Arc<CellReceptionManager> {
        Arc::clone(&self.cell_reception)
    }

    /// Send an onion cell to a peer
    pub async fn send_onion_cell(
        &self,
        peer_id: LibP2PPeerId,
        cell: Cell,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::SendOnionMessage {
                peer_id,
                cell,
                response: tx,
            })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Send an onion payload through an established circuit (Phase 3c).
    ///
    /// The payload is fragmented with `MessageFragmenter` when it exceeds
    /// `FRAGMENT_PAYLOAD_SIZE` (1885 B); each fragment is sent as its own
    /// RELAY cell wrapping a `DataSingle`/`DataBegin`/`DataFragment`/`DataEnd`
    /// payload, encrypted with the circuit's established hop keys. The exit
    /// node reassembles and delivers the payload locally.
    pub async fn send_onion_payload(
        &self,
        circuit_id: u64,
        payload: Vec<u8>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::SendOnionPayload {
                circuit_id,
                payload,
                response: tx,
            })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Build a circuit over onion cells via the live directory (Phase 3b).
    pub async fn build_onion_circuit(
        &self,
        hops: usize,
    ) -> Result<u64, Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::BuildOnionCircuit {
                hops,
                response: tx,
            })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Build a circuit over onion cells whose exit is the target peer (Phase 3b).
    ///
    /// Intermediates are picked from the live directory (relay-prefixed peers
    /// first); the target must already be in the directory (prime it first by
    /// dialing its advertised addresses).
    pub async fn build_onion_circuit_to_peer(
        &self,
        target: LibP2PPeerId,
        hops: usize,
    ) -> Result<u64, Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::BuildOnionCircuitToPeer {
                target,
                hops,
                response: tx,
            })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Node ids currently in the live onion directory (Phase 3b).
    pub async fn directory_node_ids(&self) -> Result<Vec<Vec<u8>>, Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::GetDirectoryNodes { response: tx })
            .map_err(|_| "P2P node offline")?;
        let nodes = rx.await.map_err(|_| "Command failed")?;
        Ok(nodes)
    }

    /// Hop ids of a built circuit (Phase 3b).
    pub async fn circuit_hops(
        &self,
        circuit_id: u64,
    ) -> Result<Vec<Vec<u8>>, Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::GetCircuitHops {
                circuit_id,
                response: tx,
            })
            .map_err(|_| "P2P node offline")?;
        let hops = rx.await.map_err(|_| "Command failed")?;
        hops.map_err(Box::<dyn Error + Send + Sync>::from)
    }
    /// Subscribe to a gossipsub topic
    pub async fn subscribe(&self, topic: &str) -> Result<(), Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::Subscribe {
                topic: topic.to_string(),
                response: tx,
            })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Unsubscribe from a gossipsub topic
    pub async fn unsubscribe(&self, topic: &str) -> Result<(), Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::Unsubscribe {
                topic: topic.to_string(),
                response: tx,
            })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Publish a message to a topic
    pub async fn publish(
        &self,
        topic: &str,
        data: Vec<u8>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::Publish {
                topic: topic.to_string(),
                data,
                response: tx,
            })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Send a request to a peer
    pub async fn send_request(
        &self,
        peer_id: LibP2PPeerId,
        request: QuDagRequest,
    ) -> Result<QuDagResponse, Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::SendRequest {
                peer_id,
                request,
                response: tx,
            })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Dial a peer
    pub async fn dial(&self, addr: Multiaddr) -> Result<(), Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::Dial { addr, response: tx })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Get connected peers
    pub async fn connected_peers(&self) -> Vec<LibP2PPeerId> {
        let (tx, rx) = oneshot::channel();
        if self
            .command_tx
            .send(P2PCommand::GetConnectedPeers { response: tx })
            .is_ok()
        {
            rx.await.unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    /// Get local peer ID
    pub async fn local_peer_id(&self) -> LibP2PPeerId {
        let (tx, rx) = oneshot::channel();
        if self
            .command_tx
            .send(P2PCommand::GetLocalPeerId { response: tx })
            .is_ok()
        {
            rx.await.unwrap_or_else(|_| LibP2PPeerId::random())
        } else {
            LibP2PPeerId::random()
        }
    }

    /// Add a peer address to the Kademlia routing table
    pub async fn add_address(
        &self,
        peer_id: LibP2PPeerId,
        addr: Multiaddr,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::AddAddress {
                peer_id,
                addr,
                response: tx,
            })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Get listeners
    pub async fn listeners(&self) -> Vec<Multiaddr> {
        let (tx, rx) = oneshot::channel();
        if self
            .command_tx
            .send(P2PCommand::GetListeners { response: tx })
            .is_ok()
        {
            rx.await.unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    /// Get the number of inbound puts denied by the per-peer rate limiter
    pub async fn inbound_put_denials(&self) -> u64 {
        let (tx, rx) = oneshot::channel();
        if self
            .command_tx
            .send(P2PCommand::GetInboundPutDenials { response: tx })
            .is_ok()
        {
            rx.await.unwrap_or_default()
        } else {
            0
        }
    }

    /// Get the next network event
    pub async fn next_event(&self) -> Option<P2PEvent> {
        let mut event_rx = self.event_rx.lock().await;
        event_rx.recv().await
    }

    /// Store a value in the Kademlia DHT
    pub async fn dht_put(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::DhtPut {
                key,
                value,
                response: tx,
            })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Retrieve a value from the Kademlia DHT
    pub async fn dht_get(
        &self,
        key: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::DhtGet { key, response: tx })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Retrieve a value from the Kademlia DHT, resolving only on a remote
    /// hit (a `PeerRecord` with `peer == Some(_)`), mirroring `dht_get`.
    pub async fn dht_get_remote(
        &self,
        key: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::DhtGetRemote { key, response: tx })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Remove a value from the Kademlia DHT
    pub async fn dht_remove(
        &self,
        key: Vec<u8>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::DhtRemove { key, response: tx })
            .map_err(|_| "P2P node offline")?;
        rx.await.map_err(|_| "Command failed")?
    }

    /// Evict the least-valuable DHT connections to make room (Phase 4b)
    pub async fn evict_dht_connections(
        &self,
        needed_slots: usize,
    ) -> Result<EvictionResult, Box<dyn Error + Send + Sync>> {
        let (tx, rx) = oneshot::channel();
        self.command_tx
            .send(P2PCommand::EvictDhtConnections {
                needed_slots,
                response: tx,
            })
            .map_err(|_| "P2P node offline")?;
        let result = rx.await.map_err(|_| "Command failed")?;
        Ok(result)
    }
}

impl P2PNode {
    /// Total number of inbound puts denied by the per-peer rate limiter
    /// (test/debug aid).
    pub fn inbound_put_denials(&self) -> u64 {
        self.inbound_put_limiter.denied_count()
    }

    /// Creates a new P2P network node with the given configuration
    /// Returns the node and a handle for sending commands
    pub async fn new(config: NetworkConfig) -> Result<(Self, P2PHandle), Box<dyn Error>> {
        // Node identity: persisted at `<data-dir>/node_keypair.bin` when a
        // data dir is configured (same discipline as the relay keypair, so
        // the PeerId is stable across restarts), ephemeral otherwise (e.g.
        // the attach-mode client behind `address register`/`resolve`).
        // Relay nodes generate a vanity-prefixed keypair on first start
        // ("RL" in production, "R" on testnet); the prefix is persisted
        // with the key and stable across restarts.
        let local_key = if config.node_role.is_relay() {
            let generator = if config.testnet {
                crate::node_role::generate_testnet_relay_keypair
            } else {
                crate::node_role::generate_relay_keypair
            };
            match &config.data_dir {
                Some(dir) => crate::relay_service::load_or_create_node_keypair_with(dir, generator)?,
                None => generator(),
            }
        } else {
            match &config.data_dir {
                Some(dir) => crate::relay_service::load_or_create_node_keypair(dir)?,
                None => identity::Keypair::generate_ed25519(),
            }
        };
        let local_peer_id = LibP2PPeerId::from(local_key.public());

        // A data dir first started as a client holds a non-prefixed
        // node_keypair.bin; running --relay on it would silently degrade
        // relay detection and hop ordering. Fail loudly instead of running a
        // relay with a client identity — no auto-regeneration (identity
        // stability beats convenience).
        if config.node_role.is_relay() {
            let prefix_ok = if config.testnet {
                crate::node_role::is_testnet_relay_peerid(&local_peer_id)
            } else {
                crate::node_role::is_relay_peerid(&local_peer_id)
            };
            if !prefix_ok {
                // Only reachable when an existing node_keypair.bin was loaded:
                // a freshly generated relay keypair always carries the prefix.
                if let Some(dir) = &config.data_dir {
                    return Err(format!(
                        "relay role conflict: existing node keypair at {} has PeerID {} without the required relay prefix; start with a fresh --data-dir to create a relay identity",
                        crate::relay_service::node_keypair_path(dir).display(),
                        local_peer_id
                    )
                    .into());
                }
            }
        }

        info!("Local peer ID: {}", local_peer_id);

        // Build the transport
        let (transport, relay_client) = build_transport(&local_key, local_peer_id, &config)?;

        // Set up Kademlia DHT
        let validation_config = ValidationConfig {
            enabled: config.enable_dht_validation,
            max_record_size: config.max_dht_record_size,
            strict_mode: config.strict_dht_validation,
            ..Default::default()
        };
        let store = ValidatingRecordStore::with_config(local_peer_id, validation_config);
        let mut kad_config = kad::Config::default();
        kad_config.set_replication_factor(
            std::num::NonZeroUsize::new(config.kad_replication_factor)
                .expect("Replication factor must be > 0"),
        );
        // FilterBoth: kad no longer stores inbound records itself; the app
        // handler decides storage and receives
        // `InboundRequest::PutRecord { record: Some(..) }`. The remote
        // put-ack is unconditional (libp2p-kad 0.49 behaviour.rs:1922-1946),
        // so durability is proven by the remote read-back added in step 3.
        kad_config.set_record_filtering(kad::StoreInserts::FilterBoth);
        let mut kademlia = kad::Behaviour::with_config(local_peer_id, store, kad_config);
        kademlia.set_mode(Some(kad::Mode::Server));

        // Set up Gossipsub
        let gossipsub_config = config.gossipsub_config.clone().unwrap_or_else(|| {
            GossipsubConfigBuilder::default()
                .heartbeat_interval(Duration::from_secs(10))
                .validation_mode(ValidationMode::Strict)
                .build()
                .expect("Valid gossipsub config")
        });

        let gossipsub = gossipsub::Behaviour::new(
            MessageAuthenticity::Signed(local_key.clone()),
            gossipsub_config,
        )?;

        // Set up MDNS
        let mdns = if config.enable_mdns {
            Toggle::from(Some(mdns::tokio::Behaviour::new(
                mdns::Config::default(),
                local_peer_id,
            )?))
        } else {
            Toggle::from(None)
        };

        // Set up other protocols
        let ping = ping::Behaviour::new(ping::Config::new());
        let identify = identify::Behaviour::new(identify::Config::new(
            "/qudag/2.0.0".to_string(),
            local_key.public(),
        ));

        let relay = relay::Behaviour::new(local_peer_id, Default::default());
        let dcutr = dcutr::Behaviour::new(local_peer_id);

        // Set up autonat (Phase 4b): default config (retry/timeout per the
        // vendored libp2p-autonat); use_connected is true, so no explicit
        // servers are needed — connected peers serve as probe servers.
        let autonat = if config.enable_autonat {
            Toggle::from(Some(autonat::Behaviour::new(
                local_peer_id,
                autonat::Config::default(),
            )))
        } else {
            Toggle::from(None)
        };

        // Set up request-response protocol
        let protocols = std::iter::once((
            StreamProtocol::new("/qudag/req/2.0.0"),
            ProtocolSupport::Full,
        ));
        let request_response =
            request_response::cbor::Behaviour::new(protocols, request_response::Config::default());

        // Create the network behaviour
        let behaviour = NetworkBehaviourImpl {
            kademlia,
            gossipsub,
            mdns,
            ping,
            identify,
            relay,
            relay_client,
            dcutr,
            autonat,
            request_response,
        };

        // Build the swarm
        let swarm = libp2p::Swarm::new(
            transport,
            behaviour,
            local_peer_id,
            libp2p::swarm::Config::with_tokio_executor()
                .with_idle_connection_timeout(Duration::from_secs(3600)),
        );

        // Set up channels and state
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (command_tx, command_rx) = mpsc::unbounded_channel();
        let (app_response_forwarder_tx, app_response_forwarder_rx) = mpsc::unbounded_channel();
        let (app_response_reap_tx, app_response_reap_rx) = mpsc::unbounded_channel();
        let (router_tx, _) = mpsc::channel(1024);
        let router = Router::new(router_tx);

        // Connection manager owning the (extended) connection pool (Phase 4b)
        let connection_manager = ConnectionManager::new(config.max_connections);

        // Initialize traffic obfuscation
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&config.obfuscation_key));

        // Initialize metrics if enabled
        let metrics = if std::env::var("QUDAG_METRICS").is_ok() {
            Some(()) // TODO: Initialize proper metrics
        } else {
            None
        };
        // Create the shared live onion directory and cell reception manager
        let directory = Arc::new(DirectoryClient::new());
        let circuit_manager = Arc::new(tokio::sync::Mutex::new(CircuitManager::new()));
        let onion_router =
            MLKEMOnionRouter::with_directory_client(Arc::clone(&directory)).await?;
        let cell_reception = Arc::new(CellReceptionManager::new());

        // Create the handle
        let handle = P2PHandle {
            command_tx,
            event_rx: Arc::new(Mutex::new(event_rx)),
            cell_reception: Arc::clone(&cell_reception),
        };

        // Circuit builder shares the directory, circuit manager and handle
        let circuit_builder = Arc::new(CircuitBuilder::with_default_timeout(
            Arc::clone(&directory),
            Arc::clone(&circuit_manager),
            handle.clone(),
            Arc::clone(&cell_reception),
        ));

        // Relay handler: shares the handle, reception manager and event
        // channel; owns the circuit-control bookkeeping (reverse map), the
        // per-circuit hop keys and the local exit node.
        let relay_handler = Arc::new(RelayHandler::new(
            handle.clone(),
            Arc::clone(&cell_reception),
            ExitNode::new(),
            event_tx.clone(),
            local_peer_id,
            Duration::from_secs(5),
        ));
        let cell_task_permits = Arc::new(tokio::sync::Semaphore::new(64));

        // Periodic relay circuit sweep: bounds the circuit table even on a
        // quiet node with no CREATE traffic.
        let relay_sweep_handle = Some(Arc::clone(&relay_handler).start_sweep_task());

        // Initialize message chunker (disabled for initial release)
        // let chunker_config = ChunkerConfig {
        //     max_chunk_size: 65536, // 64KB chunks
        //     enable_compression: true,
        //     compression_threshold: 1024, // Compress messages larger than 1KB
        //     ..Default::default()
        // };
        // let message_chunker = MessageChunker::new(chunker_config);

        let max_inbound_puts_per_minute = config.max_inbound_puts_per_minute;
        let node = Self {
            local_peer_id,
            swarm,
            router,
            cipher,
            event_tx,
            command_rx,
            connected_peers: HashSet::new(),
            dht_capable_peers: HashSet::new(),
            pending_requests: HashMap::new(),
            pending_dht_puts: HashMap::new(),
            pending_dht_gets: HashMap::new(),
            pending_dht_remote_gets: HashMap::new(),
            metrics,
            config,
            cell_reception,
            directory,
            circuit_manager,
            onion_router,
            circuit_builder,
            relay_handler,
            relay_sweep_handle,
            cell_task_permits,
            pending_app_responses: HashMap::new(),
            app_response_forwarder_tx,
            app_response_reap_tx,
            app_response_reap_rx,
            app_response_forwarder_rx,
            next_app_response_id: 0,
            active_reservations: HashMap::new(),
            active_circuits: HashMap::new(),
            reserved_relay_peers: HashSet::new(),
            inbound_put_limiter: crate::rate_limit::PerPeerPutRateLimiter::new(
                max_inbound_puts_per_minute,
            ),
            connection_manager,
            // message_chunker,
        };

        Ok((node, handle))
    }

    /// Starts the network node and begins listening on configured addresses
    pub async fn start(&mut self) -> Result<(), Box<dyn Error>> {
        // Listen on all configured addresses
        for addr_str in &self.config.listen_addrs {
            let addr: Multiaddr = addr_str.parse()?;
            self.swarm.listen_on(addr)?;
        }

        // Publish our own relay multiaddr into Kademlia so peers can find
        // relays without a privileged relay set.
        if let Some(relay_peer_id) = self.config.relay_peer_id {
            let relay_addr = Multiaddr::empty()
                .with(Protocol::Ip4(std::net::Ipv4Addr::LOCALHOST))
                .with(Protocol::Tcp(self.config.relay_port))
                .with(Protocol::P2p(relay_peer_id));
            self.swarm
                .behaviour_mut()
                .kademlia
                .add_address(&relay_peer_id, relay_addr);
        }

        // Fetch bootstrap peers from the configured bootstrap servers BEFORE
        // kad.bootstrap(). Fail-closed by default: a failed fetch aborts
        // startup with an error unless bootstrap_fail_open (dev-only) is set.
        let fetched = crate::bootstrap::fetch_bootstrap_peers(
            &self.config.bootstrap_servers,
            self.config.timeout,
            self.config.bootstrap_fail_open,
            3,
        )
        .await?;

        // Explicit --peer addrs keep the hard-error contract: a missing
        // /p2p/<PeerId> or a failed dial aborts startup.
        for peer_addr_str in &self.config.bootstrap_peers {
            let peer_addr: Multiaddr = peer_addr_str.parse()?;

            let peer_id = extract_peer_id(&peer_addr).ok_or_else(|| {
                format!(
                    "Peer multiaddr '{}' is missing /p2p/<PeerId> — expected e.g. /ip4/127.0.0.1/tcp/4001/p2p/<PeerId>",
                    peer_addr_str
                )
            })?;

            self.swarm
                .behaviour_mut()
                .kademlia
                .add_address(&peer_id, peer_addr.clone());

            self.swarm.dial(peer_addr).map_err(|e| {
                format!("Failed to dial bootstrap peer '{}': {}", peer_addr_str, e)
            })?;
        }

        // Peers fetched FROM a bootstrap server are best-effort: warn+skip
        // instead of aborting startup.
        for addr in fetched {
            let peer_addr_str = addr.to_string();
            let peer_addr: Multiaddr = match peer_addr_str.parse() {
                Ok(parsed) => parsed,
                Err(e) => {
                    warn!("Skipping unparseable bootstrap peer '{}': {}", peer_addr_str, e);
                    continue;
                }
            };

            let Some(peer_id) = extract_peer_id(&peer_addr) else {
                warn!(
                    "Skipping bootstrap peer '{}' (missing /p2p/<PeerId>)",
                    peer_addr_str
                );
                continue;
            };

            self.swarm
                .behaviour_mut()
                .kademlia
                .add_address(&peer_id, peer_addr.clone());

            if let Err(e) = self.swarm.dial(peer_addr) {
                warn!("Failed to dial bootstrap peer '{}': {}", peer_addr_str, e);
            }
        }

        // Bootstrap Kademlia
        if let Err(e) = self.swarm.behaviour_mut().kademlia.bootstrap() {
            warn!("Kademlia bootstrap failed: {}", e);
        }

        info!("P2P node started");
        Ok(())
    }

    /// Main event loop for the P2P node
    pub async fn run(&mut self) -> Result<(), Box<dyn Error>> {
        loop {
            tokio::select! {
                swarm_event = self.swarm.next() => {
                    if let Some(event) = swarm_event {
                        self.handle_swarm_event(event).await?;
                    }
                }
                command = self.command_rx.recv() => {
                    if let Some(cmd) = command {
                        self.handle_command(cmd).await;
                    } else {
                        // Command channel closed, exit loop
                        break;
                    }
                }
                reaped = self.app_response_reap_rx.recv() => {
                    // The app never answered within the bounded window; drop
                    // the pending entry so it cannot leak.
                    if let Some(id) = reaped {
                        self.pending_app_responses.remove(&id);
                    }
                }
                app_response = self.app_response_forwarder_rx.recv() => {
                    // The application answered an inbound RequestReceived event;
                    // forward that answer to the real inbound channel so the
                    // hop that sent the cell gets an ack.
                    if let Some((id, response)) = app_response {
                        if let Some(real_channel) = self.pending_app_responses.remove(&id) {
                            let _ = self
                                .swarm
                                .behaviour_mut()
                                .request_response
                                .send_response(real_channel, response);
                        }
                    }
                }
            }
        }
        // Abort the periodic relay sweep task so it cannot outlive the run
        // loop (including in tests that abort the run task).
        if let Some(sweep) = self.relay_sweep_handle.take() {
            sweep.abort();
        }
        Ok(())
    }

    /// Fire-and-forget OnionKey exchange: send our ML-KEM-768 public key to a peer.
    /// The peer registers us in its live directory on receipt.
    fn send_onion_key_to(&mut self, peer_id: LibP2PPeerId) {
        let public_key = self.onion_router.get_public_key().as_bytes().to_vec();
        let node_id = self.local_peer_id.to_bytes();
        let payload = encode_onion_key(&node_id, &public_key);
        self.swarm
            .behaviour_mut()
            .request_response
            .send_request(&peer_id, QuDagRequest::OnionKey(payload));
    }
    /// Handle swarm events
    async fn handle_swarm_event(
        &mut self,
        event: SwarmEvent<NetworkBehaviourEvent>,
    ) -> Result<(), Box<dyn Error>> {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                info!("Listening on {}", address);
            }
            SwarmEvent::ExternalAddrConfirmed { address } => {
                // Phase 4b: autonat (or the app) confirmed an external
                // address. Re-affirm it into the swarm's external-address set
                // and record it in the relay swarm's shared state so the
                // relay's advertised address reflects the confirmed one.
                self.swarm.add_external_address(address.clone());
                if let Some(state) = &self.config.relay_state {
                    if let Ok(mut relay_state) = state.lock() {
                        relay_state.external_addr = Some(address.clone());
                    }
                }
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                endpoint,
                num_established,
                ..
            } => {
                info!(
                    "Connection established with {} at {} ({} total connections)",
                    peer_id,
                    endpoint.get_remote_address(),
                    num_established
                );
                self.connected_peers.insert(peer_id);
                self.event_tx.send(P2PEvent::PeerConnected(peer_id))?;

                // Onion key exchange: announce our ML-KEM-768 public key so
                // the peer can register us in its live directory.
                self.send_onion_key_to(peer_id);

                // Update router
                if let Ok(socket_addr) = endpoint.get_remote_address().to_string().parse() {
                    self.router
                        .add_discovered_peer(
                            peer_id,
                            crate::discovery::DiscoveredPeer::new(
                                peer_id,
                                socket_addr,
                                crate::discovery::DiscoveryMethod::Kademlia,
                            ),
                        )
                        .await;
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established,
                ..
            } => {
                info!(
                    "Connection closed with {} ({} remaining connections)",
                    peer_id, num_established
                );
                if num_established == 0 {
                    self.connected_peers.remove(&peer_id);
                    self.dht_capable_peers.remove(&peer_id);
                    self.event_tx.send(P2PEvent::PeerDisconnected(peer_id))?;

                    // Update router
                    self.router.remove_discovered_peer(peer_id).await;
                }
            }
            SwarmEvent::Behaviour(behaviour_event) => {
                self.handle_behaviour_event(behaviour_event).await?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Handle behaviour events
    async fn handle_behaviour_event(
        &mut self,
        event: NetworkBehaviourEvent,
    ) -> Result<(), Box<dyn Error>> {
        match event {
            NetworkBehaviourEvent::Kademlia(kad_event) => {
                self.handle_kademlia_event(kad_event).await?;
            }
            NetworkBehaviourEvent::Gossipsub(gossipsub_event) => {
                self.handle_gossipsub_event(gossipsub_event).await?;
            }
            NetworkBehaviourEvent::Mdns(mdns_event) => {
                self.handle_mdns_event(mdns_event).await?;
            }
            NetworkBehaviourEvent::Ping(ping_event) => {
                self.handle_ping_event(ping_event).await?;
            }
            NetworkBehaviourEvent::Identify(identify_event) => {
                self.handle_identify_event(*identify_event).await?;
            }
            NetworkBehaviourEvent::RequestResponse(req_res_event) => {
                self.handle_request_response_event(req_res_event).await?;
            }
            NetworkBehaviourEvent::Relay(relay_event) => {
                self.handle_relay_event(relay_event).await?;
            }
            NetworkBehaviourEvent::RelayClient(relay_client_event) => {
                self.handle_relay_client_event(relay_client_event).await?;
            }
            NetworkBehaviourEvent::Dcutr(dcutr_event) => {
                self.handle_dcutr_event(dcutr_event).await?;
            }
            NetworkBehaviourEvent::Autonat(autonat_event) => {
                self.handle_autonat_event(autonat_event).await?;
            }
        }
        Ok(())
    }

    /// Handle autonat events (Phase 4b)
    ///
    /// Logs the confirmed external address when the NAT status flips to
    /// public; inbound/outbound probes are debug-only (high volume).
    async fn handle_autonat_event(
        &mut self,
        event: autonat::Event,
    ) -> Result<(), Box<dyn Error>> {
        match event {
            autonat::Event::StatusChanged {
                new: autonat::NatStatus::Public(addr),
                ..
            } => {
                info!("Autonat confirmed external address: {}", addr);
            }
            autonat::Event::StatusChanged {
                new: autonat::NatStatus::Private,
                ..
            } => {
                debug!("Autonat reports private-only connectivity");
            }
            autonat::Event::StatusChanged {
                new: autonat::NatStatus::Unknown,
                ..
            } => {
                debug!("Autonat: NAT status unknown");
            }
            _ => {}
        }
        Ok(())
    }
    /// Handle Kademlia events
    async fn handle_kademlia_event(&mut self, event: kad::Event) -> Result<(), Box<dyn Error>> {
        match event {
            kad::Event::RoutingUpdated {
                peer, addresses, ..
            } => {
                debug!("Kademlia routing updated for peer {}", peer);
                for addr in addresses.iter() {
                    self.swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer, addr.clone());
                }
                self.event_tx.send(P2PEvent::RoutingTableUpdated)?;
            }
            kad::Event::UnroutablePeer { peer } => {
                warn!("Peer {} is unroutable", peer);
            }
            kad::Event::InboundRequest { request } => {
                debug!("Kademlia inbound request: {:?}", request);
                match request {
                    kad::InboundRequest::PutRecord {
                        source,
                        record: Some(record),
                        ..
                    } => {
                        if !self.inbound_put_limiter.allow(&source) {
                            warn!("Inbound PutRecord rate limit exceeded {source}; dropping record");
                            return Ok(());
                        }
                        match self.swarm.behaviour_mut().kademlia.store_mut().put(record) {
                            Ok(()) => {
                                debug!("Stored inbound record {source}");
                            }
                            Err(e) => {
                                warn!("Rejected inbound record {source}: {e}");
                            }
                        }
                    }
                    // `record.provider` is the authenticated source peer: kad
                    // 0.49 drops AddProvider messages whose claimed node_id
                    // differs from the connection remote before emitting the
                    // event (behaviour.rs `HandlerEvent::AddProvider` guard), so
                    // the per-peer limiter keys off an identity a remote cannot
                    // spoof.
                    kad::InboundRequest::AddProvider { record: Some(record) } => {
                        let source = record.provider;
                        if !self.inbound_put_limiter.allow(&source) {
                            warn!("Inbound AddProvider rate limit exceeded {source}; dropping record");
                            return Ok(());
                        }
                        match self
                            .swarm
                            .behaviour_mut()
                            .kademlia
                            .store_mut()
                            .add_provider(record)
                        {
                            Ok(()) => {
                                debug!("Stored inbound provider record {source}");
                            }
                            Err(e) => {
                                warn!("Rejected inbound provider record {source}: {e}");
                            }
                        }
                    }
                    _ => {}
                }
            }
            kad::Event::OutboundQueryProgressed {
                id,
                result: QueryResult::PutRecord(result),
                ..
            } => {
                // Handle DHT put query result
                if let Some(response_tx) = self.pending_dht_puts.remove(&id) {
                    match result {
                        Ok(_) => {
                            let _ = response_tx.send(Ok(()));
                        }
                        Err(e) => {
                            warn!("DHT put failed: {:?}", e);
                            let _ = response_tx
                                .send(Err(format!("DHT put failed: {:?}", e).into()));
                        }
                    }
                }
            }
            kad::Event::OutboundQueryProgressed {
                id,
                result: QueryResult::GetRecord(result),
                ..
            } => {
                // Handle remote-only DHT get queries first: a local store
                // hit (`peer == None`) must NOT resolve the remote query —
                // the query continues, so the entry is removed only on a
                // remote hit, exhaustion, or error.
                if self.pending_dht_remote_gets.contains_key(&id) {
                    match &result {
                        Ok(kad::GetRecordOk::FoundRecord(peer_record))
                            if peer_record.peer.is_some() =>
                        {
                            let value = peer_record.record.value.clone();
                            if let Some(response_tx) = self.pending_dht_remote_gets.remove(&id) {
                                let _ = response_tx.send(Ok(Some(value)));
                            }
                        }
                        Ok(kad::GetRecordOk::FoundRecord(_)) => {
                            // Local store hit: leave the entry in place; the
                            // query continues.
                        }
                        Ok(kad::GetRecordOk::FinishedWithNoAdditionalRecord { .. }) => {
                            if let Some(response_tx) = self.pending_dht_remote_gets.remove(&id) {
                                let _ = response_tx.send(Ok(None));
                            }
                        }
                        Err(kad::GetRecordError::NotFound { .. }) => {
                            if let Some(response_tx) = self.pending_dht_remote_gets.remove(&id) {
                                let _ = response_tx.send(Ok(None));
                            }
                        }
                        Err(e) => {
                            warn!("DHT get failed: {:?}", e);
                            if let Some(response_tx) = self.pending_dht_remote_gets.remove(&id) {
                                let _ = response_tx.send(Err(format!("DHT get failed: {:?}", e).into()));
                            }
                        }
                    }
                }
                // Handle DHT get query result
                if let Some(response_tx) = self.pending_dht_gets.remove(&id) {
                    match result {
                        Ok(kad::GetRecordOk::FoundRecord(peer_record)) => {
                            let value = peer_record.record.value.clone();
                            let _ = response_tx.send(Ok(Some(value)));
                        }
                        Ok(kad::GetRecordOk::FinishedWithNoAdditionalRecord { .. }) => {
                            let _ = response_tx.send(Ok(None));
                        }
                        Err(kad::GetRecordError::NotFound { .. }) => {
                            let _ = response_tx.send(Ok(None));
                        }
                        Err(e) => {
                            warn!("DHT get failed: {:?}", e);
                            let _ = response_tx
                                .send(Err(format!("DHT get failed: {:?}", e).into()));
                        }
                    }
                }
            }
            kad::Event::OutboundQueryProgressed {
                result: QueryResult::GetClosestPeers(Ok(ok)),
                ..
            } => {
                // In libp2p 0.55+ GetClosestPeers returns PeerInfo; extract peer_id
                for peer_info in ok.peers {
                    let peer_id = peer_info.peer_id;
                    debug!("Found closest peer: {}", peer_id);
                    self.event_tx.send(P2PEvent::PeerDiscovered(peer_id))?;
                }
            }
            kad::Event::OutboundQueryProgressed { .. } => {}
            _ => {}
        }
        Ok(())
    }

    /// Handle Gossipsub events
    async fn handle_gossipsub_event(
        &mut self,
        event: gossipsub::Event,
    ) -> Result<(), Box<dyn Error>> {
        match event {
            gossipsub::Event::Message {
                propagation_source,
                message,
                ..
            } => {
                let topic = message.topic.to_string();
                let data = message.data;

                // Deobfuscate if needed
                let decrypted_data = match self.deobfuscate_traffic(&data) {
                    Ok(d) => d,
                    Err(_) => data, // Assume not obfuscated
                };

                self.event_tx.send(P2PEvent::MessageReceived {
                    peer_id: propagation_source,
                    topic,
                    data: decrypted_data,
                })?;
            }
            gossipsub::Event::Subscribed { peer_id, topic } => {
                debug!("Peer {} subscribed to topic {}", peer_id, topic);
            }
            gossipsub::Event::Unsubscribed { peer_id, topic } => {
                debug!("Peer {} unsubscribed from topic {}", peer_id, topic);
            }
            _ => {}
        }
        Ok(())
    }

    /// Handle MDNS events
    async fn handle_mdns_event(&mut self, event: mdns::Event) -> Result<(), Box<dyn Error>> {
        match event {
            mdns::Event::Discovered(peers) => {
                for (peer_id, addr) in peers {
                    debug!("MDNS discovered peer {} at {}", peer_id, addr);
                    self.swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer_id, addr);
                    self.event_tx.send(P2PEvent::PeerDiscovered(peer_id))?;
                }
            }
            mdns::Event::Expired(peers) => {
                for (peer_id, _) in peers {
                    debug!("MDNS peer expired: {}", peer_id);
                }
            }
        }
        Ok(())
    }

    /// Handle ping events
    async fn handle_ping_event(&mut self, event: ping::Event) -> Result<(), Box<dyn Error>> {
        match event.result {
            Ok(duration) => {
                debug!("Ping to {} successful: {:?}", event.peer, duration);
            }
            Err(e) => {
                debug!("Ping to {} failed: {}", event.peer, e);
            }
        }
        Ok(())
    }

    /// Handle identify events
    async fn handle_identify_event(
        &mut self,
        event: identify::Event,
    ) -> Result<(), Box<dyn Error>> {
        match event {
            // connection_id field added in libp2p 0.54+; use .. to ignore it
            identify::Event::Received { peer_id, info, .. } => {
                debug!(
                    "Identified peer {}: protocols={:?}, agent={}",
                    peer_id, info.protocols, info.agent_version
                );

                // Track DHT capability: only a peer that advertises the
                // Kademlia protocol can ack a put. Relay swarms (discovered
                // via mDNS) connect but do not advertise the Kademlia
                // protocol, so they must never count toward the publish
                // quorum.
                if info.protocols.contains(&kad::PROTOCOL_NAME) {
                    self.dht_capable_peers.insert(peer_id);
                }

                // Add observed addresses to Kademlia
                for addr in &info.listen_addrs {
                    self.swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer_id, addr.clone());
                }

                // When a peer advertises a relay multiaddr (an address on the
                // configured relay port), reserve a circuit on it via the
                // relay client — the relay transport initiates the reservation.
                if !self.reserved_relay_peers.contains(&peer_id) {
                    // Pick the loopback addr if present, otherwise the first
                    // matching addr. One reservation per relay (per peer id).
                    let mut best: Option<&Multiaddr> = None;
                    for addr in &info.listen_addrs {
                        let port = addr.iter().find_map(|p| match p {
                            Protocol::Tcp(port) => Some(port),
                            _ => None,
                        });
                        if port != Some(self.config.relay_port) {
                            continue;
                        }
                        let is_loopback = addr.iter().any(|p| match p {
                            Protocol::Ip4(a) => a.is_loopback(),
                            Protocol::Ip6(a) => a.is_loopback(),
                            _ => false,
                        });
                        best = match (best, is_loopback) {
                            (None, _) => Some(addr),
                            (Some(_), true) => Some(addr),
                            (Some(existing), false) => Some(existing),
                        };
                    }
                    if let Some(best) = best {
                        // Only reserve on relays discovered through the DHT
                        // (kad routing table), never merely because a peer
                        // advertised a port that happens to match ours: a
                        // malicious peer could otherwise make this node
                        // reachable through itself. Also cap the count.
                        let known_via_dht = self
                            .swarm
                            .behaviour_mut()
                            .kademlia
                            .kbuckets()
                            .any(|bucket| {
                                bucket
                                    .iter()
                                    .any(|entry| entry.node.key.preimage() == &peer_id)
                            });
                        if !known_via_dht {
                            debug!(
                                "Ignoring relay advertisement from {} (not a DHT-discovered relay)",
                                peer_id
                            );
                        } else if self.reserved_relay_peers.len() >= MAX_RESERVED_RELAYS {
                            debug!(
                                "Ignoring relay advertisement from {} (reservation cap {})",
                                peer_id, MAX_RESERVED_RELAYS
                            );
                        } else {
                        let mut circuit_addr = best.clone();
                        circuit_addr.push(Protocol::P2p(peer_id));
                        circuit_addr.push(Protocol::P2pCircuit);
                        match self.swarm.listen_on(circuit_addr.clone()) {
                            Ok(_listener_id) => {
                                self.reserved_relay_peers.insert(peer_id);
                            }
                            Err(e) => {
                                warn!("Failed to reserve circuit on relay {}: {}", circuit_addr, e);
                            }
                        }
                        }
                    }
                }
            }
            identify::Event::Sent { .. } => {}
            identify::Event::Pushed { .. } => {}
            identify::Event::Error { peer_id, error, .. } => {
                warn!("Identify error with {}: {}", peer_id, error);
            }
        }
        Ok(())
    }

    /// Handle relay events
    async fn handle_relay_event(&mut self, event: relay::Event) -> Result<(), Box<dyn Error>> {
        match event {
            relay::Event::ReservationReqAccepted {
                src_peer_id,
                renewed,
                ..
            } => {
                self.active_reservations.insert(src_peer_id, Instant::now());
                info!(
                    "Relay reservation accepted from peer {}: renewed={}",
                    src_peer_id, renewed
                );
            }
            relay::Event::ReservationReqDenied { src_peer_id, .. } => {
                warn!("Relay reservation denied by peer {}", src_peer_id);
                self.active_reservations.remove(&src_peer_id);
                // Release the slot: a denied reservation must not consume the
                // cap permanently, or a NAT'd node could never reserve again.
                self.reserved_relay_peers.remove(&src_peer_id);
            }
            relay::Event::ReservationTimedOut { src_peer_id, .. } => {
                warn!("Relay reservation timed out for peer {}", src_peer_id);
                self.active_reservations.remove(&src_peer_id);
            }
            relay::Event::ReservationClosed { src_peer_id } => {
                debug!("Relay reservation closed for peer {}", src_peer_id);
                self.active_reservations.remove(&src_peer_id);
            }
            #[allow(deprecated)]
            relay::Event::ReservationReqAcceptFailed { src_peer_id, .. } => {
                debug!("Relay reservation accept failed for peer {}", src_peer_id);
            }
            #[allow(deprecated)]
            relay::Event::ReservationReqDenyFailed { src_peer_id, .. } => {
                debug!("Relay reservation deny failed for peer {}", src_peer_id);
            }
            relay::Event::CircuitReqAccepted {
                src_peer_id,
                dst_peer_id,
            } => {
                self.active_circuits.insert(
                    (src_peer_id, dst_peer_id),
                    CircuitInfo {
                        connected_at: Instant::now(),
                    },
                );
                info!("Relay circuit accepted from {} to {}", src_peer_id, dst_peer_id);
                self.event_tx.send(P2PEvent::RelayCircuitOpened {
                    src_peer_id,
                    dst_peer_id,
                })?;
            }
            #[allow(deprecated)]
            relay::Event::CircuitReqAcceptFailed {
                src_peer_id,
                dst_peer_id,
                error,
            } => {
                warn!(
                    "Circuit request accept failed from {} to {}: {:?}",
                    src_peer_id, dst_peer_id, error
                );
            }
            relay::Event::CircuitReqDenied {
                src_peer_id,
                dst_peer_id,
                ..
            } => {
                warn!(
                    "Circuit request denied from {} to {}",
                    src_peer_id, dst_peer_id
                );
            }
            #[allow(deprecated)]
            relay::Event::CircuitReqDenyFailed {
                src_peer_id,
                dst_peer_id,
                ..
            } => {
                debug!("Relay circuit deny failed from {} to {}", src_peer_id, dst_peer_id);
            }
            #[allow(deprecated)]
            relay::Event::CircuitReqOutboundConnectFailed {
                src_peer_id,
                dst_peer_id,
                ..
            } => {
                debug!("Relay outbound connect failed from {} to {}", src_peer_id, dst_peer_id);
            }
            relay::Event::CircuitClosed {
                src_peer_id,
                dst_peer_id,
                error,
            } => {
                self.active_circuits.remove(&(src_peer_id, dst_peer_id));
                if let Some(error) = error {
                    warn!(
                        "Circuit closed between {} and {}: {:?}",
                        src_peer_id, dst_peer_id, error
                    );
                } else {
                    debug!("Circuit closed between {} and {}", src_peer_id, dst_peer_id);
                }
            }
            relay::Event::StatusChanged { status } => {
                info!("Relay advertisement status changed to {:?}", status);
            }
        }
        Ok(())
    }

    /// Handle relay client events (outbound reservations/circuits on peer relays)
    async fn handle_relay_client_event(
        &mut self,
        event: relay::client::Event,
    ) -> Result<(), Box<dyn Error>> {
        match event {
            relay::client::Event::ReservationReqAccepted {
                relay_peer_id,
                renewal,
                ..
            } => {
                info!("Relay client reservation accepted via relay {}: renewal={}", relay_peer_id, renewal);
            }
            relay::client::Event::OutboundCircuitEstablished { relay_peer_id, .. } => {
                info!("Relay client outbound circuit established via relay {}", relay_peer_id);
            }
            relay::client::Event::InboundCircuitEstablished { src_peer_id, .. } => {
                info!("Relay client inbound circuit established from {}", src_peer_id);
            }
        }
        Ok(())
    }
    /// Handle DCUTR events
    async fn handle_dcutr_event(&mut self, event: dcutr::Event) -> Result<(), Box<dyn Error>> {
        let dcutr::Event {
            remote_peer_id,
            result,
        } = event;
        match result {
            Ok(connection_id) => {
                info!(
                    "Direct connection upgrade succeeded with peer {} (connection: {:?})",
                    remote_peer_id, connection_id
                );
            }
            Err(error) => {
                warn!(
                    "Direct connection upgrade failed with {}: {:?}",
                    remote_peer_id, error
                );
            }
        }
        Ok(())
    }

    /// Handle request-response events
    async fn handle_request_response_event(
        &mut self,
        event: request_response::Event<QuDagRequest, QuDagResponse>,
    ) -> Result<(), Box<dyn Error>> {
        match event {
            // connection_id field added in libp2p 0.54+; use .. to ignore it
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request {
                    request, channel, ..
                } => {
                    match request {
                        QuDagRequest::OnionMessage(bytes) => {
                            // Decode onion cell; a cell is exactly CELL_SIZE bytes.
                            match Cell::decode(&bytes) {
                                Ok(cell) => {
                                    self.cell_reception.notify_cell_received(cell.clone()).await;
                                    // Route the cell through the relay handler
                                    // (CREATE/EXTEND/RELAY). Spawned so the event
                                    // loop never blocks on handler work.
                                    match self.cell_task_permits.clone().try_acquire_owned() {
                                        Ok(permit) => {
                                            let handler = self.relay_handler.clone();
                                            let cell_clone = cell.clone();
                                            tokio::spawn(async move {
                                                let _permit = permit;
                                                if let Err(e) = handler.handle_cell(cell_clone, peer).await {
                                                    warn!("Relay handler cell handling failed from {}: {}", peer, e);
                                                }
                                            });
                                        }
                                        Err(_) => {
                                            warn!(
                                                "Dropping onion cell from {}: relay handler concurrency limit reached",
                                                peer
                                            );
                                        }
                                    }
                                    self.event_tx.send(P2PEvent::OnionMessageReceived {
                                        peer_id: peer,
                                        cell,
                                    })?;
                                }
                                Err(e) => {
                                    warn!("Dropping undecodable onion cell from {}: {}", peer, e);
                                }
                            }

                            // Protocol-level ack; relay semantics are handled above.
                            let response = QuDagResponse::Success(vec![]);
                            self.swarm
                                .behaviour_mut()
                                .request_response
                                .send_response(channel, response)
                                .map_err(|_| "Failed to send response")?;
                        }
                        QuDagRequest::OnionKey(bytes) => {
                            // Live onion directory feed: decode the sender's
                            // node id + ML-KEM public key and register it.
                            match decode_onion_key(&bytes) {
                                Ok((node_id, public_key)) => {
                                    if let Err(e) = self.directory.register_node(node_id, public_key).await {
                                        // Full directory is a soft failure: log and ack.
                                        warn!("OnionKey registration failed: {}", e);
                                    }
                                }
                                Err(e) => {
                                    warn!("Dropping malformed OnionKey from {}: {}", peer, e);
                                }
                            }

                            // Ack with Success.
                            let response = QuDagResponse::Success(vec![]);
                            self.swarm
                                .behaviour_mut()
                                .request_response
                                .send_response(channel, response)
                                .map_err(|_| "Failed to send response")?;
                        }
                        QuDagRequest::Message { request_id, .. } => {
                            // Emit the event with a live channel; the
                            // application answers through it. The answer is
                            // forwarded to the real inbound channel by the
                            // event loop, so a relay can answer the hop that
                            // sent it the cell.
                            let (event_tx, event_rx) = oneshot::channel::<QuDagResponse>();
                            let id = self.next_app_response_id;
                            self.next_app_response_id += 1;
                            self.pending_app_responses.insert(id, channel);
                            let forwarder_tx = self.app_response_forwarder_tx.clone();
                            // Bounded wait: if the application never answers,
                            // drop the pending entry instead of leaking it.
                            let reap_tx = self.app_response_reap_tx.clone();
                            tokio::spawn(async move {
                                match tokio::time::timeout(
                                    std::time::Duration::from_secs(30),
                                    event_rx,
                                )
                                .await
                                {
                                    Ok(Ok(response)) => {
                                        let _ = forwarder_tx.send((id, response));
                                    }
                                    Ok(Err(_)) | Err(_) => {
                                        let _ = reap_tx.send(id);
                                    }
                                }
                            });
                            self.event_tx.send(P2PEvent::RequestReceived {
                                peer_id: peer,
                                request: QuDagRequest::Message {
                                    request_id,
                                    payload: Vec::new(),
                                },
                                channel: event_tx,
                            })?;
                        }
                    }
                }
                request_response::Message::Response {
                    request_id,
                    response,
                } => {
                    if let Some(tx) = self.pending_requests.remove(&request_id.to_string()) {
                        let _ = tx.send(response);
                    }
                }
            },
            request_response::Event::OutboundFailure {
                peer,
                request_id,
                error,
                .. // connection_id added in libp2p 0.54+
            } => {
                warn!(
                    "Request to {} failed (id: {}): {:?}",
                    peer, request_id, error
                );
                self.pending_requests.remove(&request_id.to_string());
            }
            request_response::Event::InboundFailure {
                peer,
                request_id,
                error,
                .. // connection_id added in libp2p 0.54+
            } => {
                warn!(
                    "Inbound request from {} failed (id: {}): {:?}",
                    peer, request_id, error
                );
            }
            _ => {}
        }
        Ok(())
    }

    /// Answer an inbound CREATE cell with a CREATED cell (ML-KEM encapsulation).
    ///
    /// The responder encapsulates to the client's ML-KEM public key and sends
    /// the ciphertext back; the client decapsulates it and derives the shared
    /// symmetric key (same ring-HKDF derivation). No per-circuit state is kept
    /// here in Phase 3b — relay-side state lands in Phase 3c.
    #[allow(dead_code)] // superseded by the relay handler's CREATE handling
    async fn handle_create_cell(&mut self, peer_id: LibP2PPeerId, cell: &Cell) -> Result<(), String> {
        use crate::onion::cells::CreatePayload;
        use crate::onion::cells::CreatedPayload;
        use qudag_crypto::kem::PublicKey as MlKemPublicKey;
        use qudag_crypto::ml_kem::MlKem768;

        let create_payload: CreatePayload = cell
            .decode_payload()
            .map_err(|e| format!("Failed to decode CREATE payload: {e}"))?;

        let public_key = MlKemPublicKey::from_bytes(&create_payload.mlkem_public_key)
            .map_err(|e| format!("Invalid ML-KEM public key: {e}"))?;

        let (ciphertext, shared_secret) = MlKem768::encapsulate(&public_key)
            .map_err(|e| format!("Encapsulation failed: {e}"))?;

        // Derive the symmetric key the client will derive (same ring-HKDF).
        let _ = crate::onion::derive_symmetric_key(shared_secret.as_bytes())
            .map_err(|e| format!("Key derivation failed: {e}"))?;

        let created_payload = CreatedPayload {
            mlkem_ciphertext: ciphertext.as_bytes().to_vec(),
            handshake_data: vec![],
        };

        let created_cell = Cell::from_payload(
            cell.circuit_id,
            CellCommand::Created,
            &created_payload,
        )
        .map_err(|e| format!("Failed to create CREATED cell: {e}"))?;

        self.send_onion_cell_internal(peer_id, created_cell)
            .await
            .map_err(|e| format!("Failed to send CREATED cell: {e}"))?;

        Ok(())
    }

    /// Handle commands received from P2PHandle
    async fn handle_command(&mut self, command: P2PCommand) {
        match command {
            P2PCommand::Subscribe { topic, response } => {
                let result = self.subscribe_internal(&topic).await;
                let _ = response.send(result);
            }
            P2PCommand::Unsubscribe { topic, response } => {
                let result = self.unsubscribe_internal(&topic).await;
                let _ = response.send(result);
            }
            P2PCommand::Publish {
                topic,
                data,
                response,
            } => {
                let result = self.publish_internal(&topic, data).await;
                let _ = response.send(result);
            }
            P2PCommand::SendRequest {
                peer_id,
                request,
                response,
            } => {
                let result = self.send_request_internal(peer_id, request).await;
                let _ = response.send(result);
            }
            P2PCommand::SendOnionMessage {
                peer_id,
                cell,
                response,
            } => {
                let result = self.send_onion_cell_internal(peer_id, cell).await;
                let _ = response.send(result);
            }
            P2PCommand::SendOnionPayload {
                circuit_id,
                payload,
                response,
            } => {
                let result = self.send_onion_payload_internal(circuit_id, payload).await;
                let _ = response.send(result);
            }
            P2PCommand::Dial { addr, response } => {
                let result = self.dial_internal(addr).await;
                let _ = response.send(result);
            }
            P2PCommand::GetConnectedPeers { response } => {
                let peers = self.connected_peers.iter().copied().collect();
                let _ = response.send(peers);
            }
            P2PCommand::GetLocalPeerId { response } => {
                let _ = response.send(self.local_peer_id);
            }
            P2PCommand::GetListeners { response } => {
                let listeners = self.swarm.listeners().cloned().collect();
                let _ = response.send(listeners);
            }
            P2PCommand::GetInboundPutDenials { response } => {
                let _ = response.send(self.inbound_put_denials());
            }
            P2PCommand::AddAddress {
                peer_id,
                addr,
                response,
            } => {
                let result = self.add_address_internal(peer_id, addr).await;
                let _ = response.send(result);
            }
            P2PCommand::DhtPut {
                key,
                value,
                response,
            } => {
                // Pass the response channel to the internal method; it fires
                // when the DHT query completes
                self.dht_put_internal(key, value, response).await;
            }
            P2PCommand::DhtGet { key, response } => {
                // Pass the response channel to the internal method; it fires
                // when the DHT query completes
                self.dht_get_internal(key, response).await;
            }
            P2PCommand::DhtGetRemote { key, response } => {
                // Pass the response channel to the internal method; it fires
                // when the DHT query completes
                self.dht_get_remote_internal(key, response).await;
            }
            P2PCommand::DhtRemove { key, response } => {
                let result = self.dht_remove_internal(key).await;
                let _ = response.send(result);
            }
            P2PCommand::BuildOnionCircuit { hops, response } => {
                // Build off the event-loop path: the build awaits the CREATED
                // cell, which is delivered by the event loop itself.
                let builder = self.circuit_builder.clone();
                tokio::spawn(async move {
                    let result = builder.build_circuit(hops).await;
                    let _ = response.send(result.map_err(|e| {
                        Box::<dyn Error + Send + Sync>::from(e.to_string())
                    }));
                });
            }
            P2PCommand::BuildOnionCircuitToPeer {
                target,
                hops,
                response,
            } => {
                // Build off the event-loop path: the build awaits the CREATED
                // cell, which is delivered by the event loop itself.
                let builder = self.circuit_builder.clone();
                tokio::spawn(async move {
                    let result = builder.build_circuit_to_peer(&target, hops).await;
                    let _ = response.send(result.map_err(|e| {
                        Box::<dyn Error + Send + Sync>::from(e.to_string())
                    }));
                });
            }
            P2PCommand::GetDirectoryNodes { response } => {
                let nodes: Vec<Vec<u8>> = self.directory.nodes().await.into_iter().map(|n| n.id).collect();
                let _ = response.send(nodes);
            }
            P2PCommand::GetCircuitHops { circuit_id, response } => {
                let result = {
                    let manager = self.circuit_manager.lock().await;
                    match manager.get_circuit(circuit_id) {
                        Some(circuit) => Ok(circuit.hops.clone()),
                        None => Err(format!("Circuit {circuit_id} not found")),
                    }
                };
                let _ = response.send(result);
            }
            P2PCommand::EvictDhtConnections {
                needed_slots,
                response,
            } => {
                let result = self.connection_manager.evict_dht_connections(needed_slots);
                let _ = response.send(result);
            }
        }
    }

    /// Internal subscribe method
    async fn subscribe_internal(
        &mut self,
        topic: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let topic = IdentTopic::new(topic);
        self.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&topic)
            .map_err(|e| format!("Subscribe error: {}", e))?;
        info!("Subscribed to topic: {}", topic);
        Ok(())
    }

    /// Internal unsubscribe method
    async fn unsubscribe_internal(
        &mut self,
        topic: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let topic = IdentTopic::new(topic);
        // In libp2p 0.55+ unsubscribe returns bool, not Result
        let _was_subscribed = self.swarm.behaviour_mut().gossipsub.unsubscribe(&topic);
        info!("Unsubscribed from topic: {}", topic);
        Ok(())
    }

    /// Internal publish method
    async fn publish_internal(
        &mut self,
        topic: &str,
        data: Vec<u8>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let topic = IdentTopic::new(topic);

        // Obfuscate traffic if configured
        let message_data = self
            .obfuscate_traffic(&data)
            .map_err(|e| format!("Obfuscation error: {}", e))?;

        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic.clone(), message_data)
            .map_err(|e| format!("Publish error: {}", e))?;

        debug!("Published message to topic: {}", topic);
        Ok(())
    }

    /// Internal send request method with chunking support
    async fn send_request_internal(
        &mut self,
        peer_id: LibP2PPeerId,
        request: QuDagRequest,
    ) -> Result<QuDagResponse, Box<dyn Error + Send + Sync>> {
        let request_id = request.request_id();

        // Check if message needs chunking
        let network_message = NetworkMessage {
            id: request.request_id(),
            source: vec![0],      // Placeholder source
            destination: vec![0], // Placeholder destination
            payload: request.payload().to_vec(),
            priority: MessagePriority::Normal,
            ttl: Duration::from_secs(60),
        };

        // Chunking disabled for initial release - send message directly
        // let chunks = self.message_chunker.chunk_message(&network_message).await
        //     .map_err(|e| format!("Chunking error: {:?}", e))?;

        // Send message directly without chunking
        let request = QuDagRequest::Message {
            request_id: request_id.clone(),
            payload: bincode::serialize(&network_message)
                .map_err(|e| format!("Serialization error: {}", e))?,
        };

        // Setup response handling
        let (tx, rx) = oneshot::channel();
        self.pending_requests.insert(request_id.clone(), tx);

        self.swarm
            .behaviour_mut()
            .request_response
            .send_request(&peer_id, request);

        // Wait for response with timeout
        match tokio::time::timeout(self.config.timeout, rx).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) => Err("Response channel closed".into()),
            Err(_) => {
                self.pending_requests.remove(&request_id);
                Err("Request timeout".into())
            }
        }
    }

    /// Internal send onion cell method
    async fn send_onion_cell_internal(
        &mut self,
        peer_id: LibP2PPeerId,
        cell: Cell,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let request = QuDagRequest::OnionMessage(cell.encode());

        self.swarm
            .behaviour_mut()
            .request_response
            .send_request(&peer_id, request);

        debug!("Sent onion cell to peer: {:?}", peer_id);
        Ok(())
    }

    /// Send an onion payload through an established circuit (Phase 3c).
    ///
    /// Fragments the payload with `MessageFragmenter` (single-cell
    /// optimization when it fits), wraps each fragment in a RELAY cell
    /// carrying a `DataSingle`/`DataBegin`/`DataFragment`/`DataEnd` payload,
    /// encrypts with the circuit's established hop keys (innermost first, as
    /// in the circuit builder), and queues one cell per fragment to the
    /// circuit's entry hop.
    async fn send_onion_payload_internal(
        &mut self,
        circuit_id: u64,
        payload: Vec<u8>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let (entry_peer, hop_keys) = {
            let manager = self.circuit_manager.lock().await;
            let circuit = manager
                .get_circuit(circuit_id)
                .ok_or(format!("Circuit {circuit_id} not found"))?;
            let first_hop = circuit
                .hops
                .first()
                .ok_or("Circuit has no hops")?;
            let entry = LibP2PPeerId::from_bytes(first_hop)
                .map_err(|e| format!("Invalid entry peer id: {e}"))?;
            (entry, circuit.hop_keys.clone())
        };

        if hop_keys.is_empty() {
            return Err("Circuit has no established hop keys".into());
        }

        let fragmenter = MessageFragmenter::new();
        let plan = fragmenter
            .fragment_message(&payload)
            .map_err(|e| format!("Fragmentation failed: {e}"))?;

        // Stream 1 is the data stream; stream 0 is circuit control.
        let stream_id = 1u16;

        for fragment in plan.fragments {
            let (relay_command, data) = match fragment.fragment_type {
                FragmentType::Single => (
                    RelayCommand::DataSingle,
                    bincode::serialize(&DataSinglePayload {
                        data: fragment.data,
                        message_id: Some(plan.message_id),
                    })
                    .map_err(|e| format!("Serialization failed: {e}"))?,
                ),
                FragmentType::Begin => (
                    RelayCommand::DataBegin,
                    bincode::serialize(&DataBeginPayload {
                        message_id: plan.message_id,
                        total_fragments: fragment.total_fragments.unwrap_or(plan.total_fragments),
                        sequence: fragment.sequence,
                        total_size: fragment.total_size.unwrap_or(plan.total_size),
                        data: fragment.data,
                        priority: 0,
                    })
                    .map_err(|e| format!("Serialization failed: {e}"))?,
                ),
                FragmentType::Middle => (
                    RelayCommand::DataFragment,
                    bincode::serialize(&DataFragmentPayload {
                        message_id: plan.message_id,
                        sequence: fragment.sequence,
                        data: fragment.data,
                    })
                    .map_err(|e| format!("Serialization failed: {e}"))?,
                ),
                FragmentType::End => (
                    RelayCommand::DataEnd,
                    bincode::serialize(&DataEndPayload {
                        message_id: plan.message_id,
                        sequence: fragment.sequence,
                        data: fragment.data,
                        checksum: fragment.checksum,
                    })
                    .map_err(|e| format!("Serialization failed: {e}"))?,
                ),
            };

            let relay_payload = RelayPayload {
                relay_command,
                stream_id,
                data,
            };

            // Encrypt with the established hop keys, innermost first (same
            // order as the circuit builder's extend_circuit).
            let mut data_bytes = bincode::serialize(&relay_payload)
                .map_err(|e| format!("Serialization failed: {e}"))?;
            for key in hop_keys.iter().rev() {
                data_bytes = encrypt_layer(key, &data_bytes)
                    .map_err(|e| format!("Encryption failed: {e}"))?;
            }

            // Prepend the 4-byte length prefix (same pattern as CREATE cells).
            let payload_len = data_bytes.len() as u32;
            let mut prefixed = payload_len.to_be_bytes().to_vec();
            prefixed.extend_from_slice(&data_bytes);

            let cell = Cell::new_u64(circuit_id, CellCommand::Relay, prefixed)
                .map_err(|e| format!("Cell creation failed: {e}"))?;

            self.send_onion_cell_internal(entry_peer, cell).await?;
        }

        Ok(())
    }

    /// Internal dial method
    async fn dial_internal(
        &mut self,
        peer_addr: Multiaddr,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.swarm
            .dial(peer_addr)
            .map_err(|e| format!("Dial error: {}", e))?;
        Ok(())
    }

    /// Internal DHT put method
    async fn dht_put_internal(
        &mut self,
        key: Vec<u8>,
        value: Vec<u8>,
        response_tx: DhtPutResponse,
    ) {
        let record = kad::Record::new(key, value);


        // Publish must not be satisfied by a single peer: translate the
        // configured quorum into one the reachable peer set can satisfy.
        // This counts put acks, not stores — under FilterBoth the remote
        // ack is unconditional, so a satisfied quorum only means that many
        // peers accepted the put message; durability still rests on the
        // remote read-back.
        //
        // The quorum must count only peers that can actually ack a DHT put:
        // connected peers that identified as advertising Kademlia. A raw
        // connection count OVERCOUNTS: the mDNS handler feeds every
        // discovered peer into the address book / kad routing table
        // (`kademlia.add_address`), while it is connections that put peers
        // into `connected_peers`; relay swarms — which do not advertise the
        // Kademlia protocol and cannot ack a put — are in both, so neither
        // count works. That is how a two-node network with two relay
        // connections computed N(3) from four connections and could never
        // satisfy it.
        //
        // OVERCOUNT is structurally impossible for the non-kad class: a
        // peer that never advertises kad over identify is never counted. A
        // counted peer can still be absent from the routing table (e.g.
        // `add_address` returned `Pending` on a full bucket, or the peer
        // identified with no usable listen addrs), so a counted peer may
        // still not be queried.
        //
        // A transient UNDERCOUNT (identify not yet completed) is benign and
        // must NOT be "fixed" with a fallback: with 0 or 1
        // identified-capable peers the floor keeps the quorum at N(2), and
        // the two real kad peers satisfy N(2) with their two acks. This is
        // exactly why the measured failure was N(3), not N(2). Beyond the
        // 0–1 case, an undercount cannot fail a publish; it can lower the
        // quorum by at most one step (e.g. `N(2)` instead of `N(3)`) until
        // identify completes, and the unconditional FilterBoth ack already
        // makes quorum strength weak evidence.
        let dht_capable = dht_quorum_peer_count(&self.dht_capable_peers, &self.connected_peers);
        let quorum = effective_put_quorum(
            self.config.dht_put_quorum,
            self.config.kad_replication_factor,
            dht_capable,
        );
        debug!(
            "dht put quorum: dht_capable={} connected={} quorum={:?}",
            dht_capable,
            self.connected_peers.len(),
            quorum
        );

        match self
            .swarm
            .behaviour_mut()
            .kademlia
            .put_record(record, quorum)
        {
            Ok(query_id) => {
                // Store the response channel to send the result when the query completes
                self.pending_dht_puts.insert(query_id, response_tx);
            }
            Err(e) => {
                // The record was not stored locally (e.g. validation failure);
                // there is no query to await, so fail fast with the error.
                warn!("DHT put failed to start: {}", e);
                let _ = response_tx.send(Err(format!("DHT put failed: {}", e).into()));
            }
        }
    }

    /// Internal DHT remote get method
    ///
    /// Mirrors `dht_get_internal` but records the channel in the remote-only
    /// pending map so a local store hit (`peer == None`) leaves the query
    /// pending instead of resolving it.
    async fn dht_get_remote_internal(
        &mut self,
        key: Vec<u8>,
        response_tx: DhtGetResponse,
    ) {
        let record_key = kad::RecordKey::new(&key);


        let query_id = self
            .swarm
            .behaviour_mut()
            .kademlia
            .get_record(record_key);


        // Store the response channel in the remote-only map; it resolves on
        // a remote hit (see the GetRecord arm of `handle_kademlia_event`).
        self.pending_dht_remote_gets.insert(query_id, response_tx);
    }

    /// Internal DHT get method
    async fn dht_get_internal(
        &mut self,
        key: Vec<u8>,
        response_tx: DhtGetResponse,
    ) {
        let record_key = kad::RecordKey::new(&key);


        let query_id = self
            .swarm
            .behaviour_mut()
            .kademlia
            .get_record(record_key);


        // Store the response channel to send the result when the query completes
        self.pending_dht_gets.insert(query_id, response_tx);
    }

    /// Internal DHT remove method
    ///
    /// `remove_record` in libp2p-kad 0.49 is a local-only operation (no
    /// `QueryResult::RemoveRecord` and no `OutboundQueryProgressed` event is
    /// emitted for it); it removes the record from local storage when this
    /// node is the publisher. Removal is therefore resolved synchronously.
    async fn dht_remove_internal(
        &mut self,
        key: Vec<u8>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let record_key = kad::RecordKey::new(&key);

        self.swarm
            .behaviour_mut()
            .kademlia
            .remove_record(&record_key);

        Ok(())
    }

    /// Internal add-address method
    async fn add_address_internal(
        &mut self,
        peer_id: LibP2PPeerId,
        addr: Multiaddr,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        // Routing-table update is best-effort (bucket-full/failed updates are
        // logged inside kademlia); the dial itself is what carries the DHT query.
        self.swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
        Ok(())
    }

    /// Obfuscates traffic using ChaCha20-Poly1305
    fn obfuscate_traffic(&self, data: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut nonce = [0u8; 12];
        thread_rng().fill_bytes(&mut nonce);
        let nonce = Nonce::from_slice(&nonce);

        let mut encrypted = self
            .cipher
            .encrypt(nonce, data)
            .map_err(|e| format!("Encryption error: {}", e))?;

        // Prepend nonce to encrypted data
        let mut result = nonce.to_vec();
        result.append(&mut encrypted);
        Ok(result)
    }

    /// Deobfuscates traffic using ChaCha20-Poly1305
    fn deobfuscate_traffic(&self, data: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
        if data.len() < 12 {
            return Err("Data too short".into());
        }

        let nonce = Nonce::from_slice(&data[..12]);
        let encrypted = &data[12..];

        self.cipher
            .decrypt(nonce, encrypted)
            .map_err(|e| format!("Decryption error: {}", e).into())
    }
}

impl Drop for P2PNode {
    fn drop(&mut self) {
        if let Some(handle) = self.relay_sweep_handle.take() {
            handle.abort();
        }
    }
}

/// Boxed network transport: each connection yields `(PeerId, yamux muxer)`.
type NetworkTransport = Boxed<(LibP2PPeerId, StreamMuxerBox)>;

/// Build the transport layer with multiple protocol support
fn build_transport(
    local_key: &Keypair,
    local_peer_id: LibP2PPeerId,
    config: &NetworkConfig,
) -> Result<(NetworkTransport, relay::client::Behaviour), Box<dyn Error>> {
    let noise = noise::Config::new(local_key)?;

    // Build base TCP transport
    let tcp = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true));

    // Memory transport for testing
    let memory = MemoryTransport::default();

    // Combine transports
    let base_transport = tcp.or_transport(memory);

    // Add WebSocket support if enabled
    let base: Boxed<(LibP2PPeerId, StreamMuxerBox)> = if config.enable_websocket {
        let ws = websocket::Config::new(tcp::tokio::Transport::new(
            tcp::Config::default().nodelay(true),
        ));
        base_transport
            .or_transport(ws)
            .upgrade(upgrade::Version::V1)
            .authenticate(noise)
            .multiplex(yamux::Config::default())
            .timeout(Duration::from_secs(20))
            .boxed()
    } else {
        base_transport
            .upgrade(upgrade::Version::V1)
            .authenticate(noise)
            .multiplex(yamux::Config::default())
            .timeout(Duration::from_secs(20))
            .boxed()
    };

    // Relay client transport: handles relayed multiaddrs (`/p2p-circuit`), e.g.
    // reservations on a peer's relay swarm. The paired `relay::client::Behaviour`
    // must be installed alongside this transport, otherwise the transport's
    // channel backs up and reservations never complete.
    let (relay_transport, relay_client) = relay::client::new(local_peer_id);
    let relay_noise = noise::Config::new(local_key)?;
    let relay_transport = relay_transport
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(relay_noise)
        .multiplex(yamux::Config::default())
        .map(|(p, c), _| (p, StreamMuxerBox::new(c)))
        .boxed();

    let transport = relay_transport
        .or_transport(base)
        .map(|either, _| either.into_inner())
        .boxed();

    Ok((transport, relay_client))
}

/// Extract peer ID from multiaddr if present
fn extract_peer_id(addr: &Multiaddr) -> Option<LibP2PPeerId> {
    addr.iter().find_map(|p| match p {
        Protocol::P2p(peer_id) => Some(peer_id),
        _ => None,
    })
}

/// Count the connected peers that are identify-verified as DHT-capable
/// (they advertised the Kademlia protocol). A connected peer that never
/// identified as kad-capable (e.g. a relay swarm) and a capable peer that
/// is no longer connected are both excluded.
fn dht_quorum_peer_count(
    capable: &HashSet<LibP2PPeerId>,
    connected: &HashSet<LibP2PPeerId>,
) -> usize {
    capable.intersection(connected).count()
}

/// Translate a configured DHT put quorum into one the network can actually
/// satisfy. libp2p-kad 0.49 evaluates [`kad::Quorum::Majority`] against the
/// configured replication factor (7 by default), so a literal Majority would
/// need 4 puts and a two-node network could never publish. `Majority` is
/// therefore re-expressed as a majority of *reachable* peers, floored at 2 so
/// a single accepting replica can never satisfy the default.
fn effective_put_quorum(
    mode: kad::Quorum,
    replication_factor: usize,
    connected_peers: usize,
) -> kad::Quorum {
    match mode {
        kad::Quorum::Majority => {
            let reachable = replication_factor.min(connected_peers);
            let n = (reachable / 2 + 1).max(2);
            kad::Quorum::N(std::num::NonZeroUsize::new(n).expect("quorum floor is 2"))
        }
        other => other,
    }
}

/// Type alias for stream muxer
type StreamMuxerBox = libp2p::core::muxing::StreamMuxerBox;

/// Type aliases for missing libp2p types in 0.53
#[allow(dead_code)]
type TransactionId = [u8; 12];
#[allow(dead_code)]
type Message = Vec<u8>;

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `client` while the node event loop serves its commands; handle
    /// requests are only answered while `P2PNode::run` is polled.
    async fn with_running_node<T>(
        node: &mut P2PNode,
        client: impl std::future::Future<Output = T>,
    ) -> T {
        tokio::select! {
            result = node.run() => panic!(
                "P2P node stopped early: {:?}",
                result.err().map(|e| e.to_string())
            ),
            output = client => output,
        }
    }

    #[tokio::test]
    async fn test_node_creation() {
        let config = NetworkConfig::default();
        let (mut node, handle) = P2PNode::new(config).await.unwrap();
        let peer_id = with_running_node(&mut node, handle.local_peer_id()).await;
        assert!(!peer_id.to_string().is_empty());
    }

    #[tokio::test]
    async fn test_traffic_obfuscation() {
        let config = NetworkConfig::default();
        let (node, _handle) = P2PNode::new(config).await.unwrap();

        let test_data = b"test message";
        let obfuscated = node.obfuscate_traffic(test_data).unwrap();
        let deobfuscated = node.deobfuscate_traffic(&obfuscated).unwrap();

        assert_eq!(test_data.to_vec(), deobfuscated);
    }

    #[tokio::test]
    async fn test_node_start() {
        let config = NetworkConfig {
            listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".to_string()],
            enable_mdns: false, // Disable MDNS for tests
            ..Default::default()
        };

        let (mut node, handle) = P2PNode::new(config).await.unwrap();
        node.start().await.unwrap();

        let listeners = with_running_node(&mut node, async {
            // Give it a moment to bind
            tokio::time::sleep(Duration::from_millis(100)).await;
            handle.listeners().await
        })
        .await;
        assert!(!listeners.is_empty());
    }

    #[tokio::test]
    async fn test_pubsub() {
        let config = NetworkConfig::default();
        let (mut node, handle) = P2PNode::new(config).await.unwrap();

        let topic = "test-topic";
        let test_data = vec![1, 2, 3, 4, 5];
        with_running_node(&mut node, async {
            handle.subscribe(topic).await.unwrap();

            // gossipsub refuses to publish while no peer is subscribed to the topic
            let err = handle.publish(topic, test_data).await.unwrap_err();
            assert!(err.to_string().contains("NoPeersSubscribedToTopic"));

            handle.unsubscribe(topic).await.unwrap();
        })
        .await;
    }

    #[test]
    fn test_dht_replication_default_is_seven() {
        let config = NetworkConfig::default();
        assert_eq!(config.kad_replication_factor, 7);
    }

    #[test]
    fn test_dht_replication_factor_configurable() {
        let config = NetworkConfig {
            kad_replication_factor: 3,
            ..Default::default()
        };
        assert_eq!(config.kad_replication_factor, 3);

        // A custom large value is also honored (kept configurable)
        let config_large = NetworkConfig {
            kad_replication_factor: 20,
            ..Default::default()
        };
        assert_eq!(config_large.kad_replication_factor, 20);
    }

    #[test]
    fn test_effective_put_quorum() {
        // Majority -> floored majority of reachable peers.
        let majority = kad::Quorum::Majority;
        assert!(matches!(
            effective_put_quorum(majority, 7, 0),
            kad::Quorum::N(n) if n.get() == 2
        ));
        assert!(matches!(
            effective_put_quorum(majority, 7, 1),
            kad::Quorum::N(n) if n.get() == 2
        ));
        assert!(matches!(
            effective_put_quorum(majority, 7, 2),
            kad::Quorum::N(n) if n.get() == 2
        ));
        assert!(matches!(
            effective_put_quorum(majority, 7, 7),
            kad::Quorum::N(n) if n.get() == 4
        ));
        assert!(matches!(
            effective_put_quorum(majority, 7, 20),
            kad::Quorum::N(n) if n.get() == 4
        ));
        // Pass-through modes.
        assert!(matches!(
            effective_put_quorum(kad::Quorum::One, 7, 3),
            kad::Quorum::One
        ));
        let n3 = std::num::NonZeroUsize::new(3).expect("3 != 0");
        assert!(matches!(
            effective_put_quorum(kad::Quorum::N(n3), 7, 2),
            kad::Quorum::N(n) if n.get() == 3
        ));
        assert!(matches!(
            effective_put_quorum(kad::Quorum::All, 7, 2),
            kad::Quorum::All
        ));
        // Default config publishes with a Majority quorum.
        assert!(matches!(
            NetworkConfig::default().dht_put_quorum,
            kad::Quorum::Majority
        ));
    }

    #[test]
    fn test_dht_quorum_peer_count() {
        // Empty sets -> 0.
        let empty: HashSet<LibP2PPeerId> = HashSet::new();
        assert_eq!(dht_quorum_peer_count(&empty, &empty), 0);

        let a = LibP2PPeerId::random();
        let b = LibP2PPeerId::random();
        let relay = LibP2PPeerId::random();

        // Capable subset of connected: the intersection counts, and a
        // connected peer that never identified as kad-capable (e.g. a relay
        // swarm) does not.
        let capable: HashSet<LibP2PPeerId> = [a, b].into_iter().collect();
        let connected: HashSet<LibP2PPeerId> = [a, b, relay].into_iter().collect();
        assert_eq!(dht_quorum_peer_count(&capable, &connected), 2);

        // A capable peer that is no longer connected does not count.
        let connected_a: HashSet<LibP2PPeerId> = [a].into_iter().collect();
        assert_eq!(dht_quorum_peer_count(&capable, &connected_a), 1);

        // Disjoint sets -> 0.
        let only_relay: HashSet<LibP2PPeerId> = [relay].into_iter().collect();
        assert_eq!(dht_quorum_peer_count(&capable, &only_relay), 0);
    }

    #[tokio::test]
    async fn test_autonat_wired() {
        // 1. The behaviour set contains autonat
        let config = NetworkConfig {
            enable_autonat: true,
            ..Default::default()
        };
        let (node, _handle) = P2PNode::new(config).await.unwrap();
        assert!(node.swarm.behaviour().autonat.is_enabled());

        // 2. P2PNode::new constructs it with enable_autonat true (the default)
        let (default_node, _default_handle) = P2PNode::new(NetworkConfig::default()).await.unwrap();
        assert!(default_node.swarm.behaviour().autonat.is_enabled());

        // enable_autonat = false disables it entirely
        let (disabled_node, _disabled_handle) = P2PNode::new(NetworkConfig {
            enable_autonat: false,
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(!disabled_node.swarm.behaviour().autonat.is_enabled());

        // 3. The event arm dispatches a synthetic autonat::Event without panicking
        let mut node = default_node;
        let synthetic = autonat::Event::StatusChanged {
            old: autonat::NatStatus::Unknown,
            new: autonat::NatStatus::Public(
                "/ip4/203.0.113.1/tcp/4001".parse().unwrap(),
            ),
        };
        node.handle_autonat_event(synthetic).await.unwrap();

        // A synthetic ExternalAddrConfirmed swarm event is handled without panic
        let event = SwarmEvent::ExternalAddrConfirmed {
            address: "/ip4/203.0.113.1/tcp/4001".parse().unwrap(),
        };
        node.handle_swarm_event(event).await.unwrap();
    }
}
