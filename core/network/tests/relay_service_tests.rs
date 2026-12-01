//! Stage 8 tests: every node relays.
//!
//! - `test_reservation_accepted_on_relay_swarm` — a client swarm dials a node's
//!   relay swarm and reserves on it; the relay side observes `ReservationReqAccepted`.
//! - `test_circuit_carried_for_third_peer` — two client swarms connect through a
//!   third node's relay swarm over a relay circuit.
//! - `test_relay_keypair_persisted` — the relay keypair is persisted and the
//!   relay PeerId is identical across restarts.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use libp2p::core::multiaddr::{Multiaddr, Protocol};
use libp2p::PeerId;
use qudag_crypto::ml_kem::MlKem768;
use qudag_network::onion::cells::{
    Cell, CellCommand, CreatePayload, ExtendPayload, HandshakeType,
};
use qudag_network::onion::exit_node::ExitNode;
use qudag_network::onion::relay_handler::{RelayHandler, RelayLimits};
use qudag_network::onion::OnionError;
use qudag_network::p2p::{NetworkConfig, P2PEvent, P2PHandle, P2PNode};
use qudag_network::relay_service::{RelayService, RelaySwarmConfig};

/// Give the relay swarm / swarms enough time to come up and exchange identifies.
const TIMEOUT: Duration = Duration::from_secs(15);

fn unique_temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qudag-relay-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn tcp_port(addr: &Multiaddr) -> u16 {
    addr.iter()
        .find_map(|p| match p {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .expect("relay listen addr has a tcp port")
}

/// Loopback dial address for the relay swarm (observed addr uses 0.0.0.0).
fn relay_dial_addr(service: &RelayService) -> Multiaddr {
    let observed = service
        .observed_listen_addr()
        .expect("relay swarm reports an observed listen address");
    Multiaddr::empty()
        .with(Protocol::Ip4(std::net::Ipv4Addr::LOCALHOST))
        .with(Protocol::Tcp(tcp_port(&observed)))
        .with(Protocol::P2p(service.peer_id()))
}

/// The relayed circuit address for `dst_peer_id`: a reservation listener.
fn circuit_addr(relay_addr: &Multiaddr, dst_peer_id: PeerId) -> Multiaddr {
    let mut a = relay_addr.clone();
    a.push(Protocol::P2pCircuit);
    a.push(Protocol::P2p(dst_peer_id));
    a
}

/// Wait (bounded) until the relay swarm reports its listen address.
async fn wait_for_listen_addr(service: &RelayService, timeout: Duration) -> Multiaddr {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(addr) = service.observed_listen_addr() {
            return addr;
        }
        assert!(
            Instant::now() < deadline,
            "relay swarm did not report a listen address within {:?}",
            timeout
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait (bounded) until the relay side records a reservation from `peer_id`.
async fn wait_for_reservation(
    service: &RelayService,
    peer_id: PeerId,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if service.reserved_peers().contains(&peer_id) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait (bounded) until the relay side records the circuit `(src, dst)`.
async fn wait_for_circuit(
    service: &RelayService,
    src: PeerId,
    dst: PeerId,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if service.circuits().contains(&(src, dst)) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait (bounded) until `handle` reports a connection to `peer_id`.
async fn wait_for_connection(
    handle: &P2PHandle,
    peer_id: PeerId,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if handle.connected_peers().await.contains(&peer_id) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Start a client P2PNode against the relay service's (observed) port.
///
/// Returns the handle and the background run task. The node's own identity is
/// ephemeral here (no data dir configured); `qudag start` persists it at
/// `<data-dir>/node_keypair.bin` instead.
async fn start_client_node(
    relay_port: u16,
    relay_peer_id: PeerId,
) -> (P2PHandle, tokio::task::JoinHandle<()>) {
    let config = NetworkConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        enable_mdns: false,
        relay_port,
        relay_peer_id: Some(relay_peer_id),
        ..Default::default()
    };
    let (mut node, handle) = P2PNode::new(config).await.unwrap();
    node.start().await.unwrap();
    let run = tokio::spawn(async move {
        let _ = node.run().await;
    });
    (handle, run)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_reservation_accepted_on_relay_swarm() {
    // Relay swarm on an ephemeral port, keypair in a temp data dir
    let dir = unique_temp_dir();
    let config = RelaySwarmConfig {
        data_dir: dir.clone(),
        relay_port: 0,
advertise_host: std::net::Ipv4Addr::LOCALHOST,
    };
    let mut service = RelayService::new(config).unwrap();
    service.start().unwrap();

    // Wait for the observed listen address (the service reports it via the thread)
    let observed = wait_for_listen_addr(&service, TIMEOUT).await;
    let actual_port = tcp_port(&observed);
    let relay_addr = relay_dial_addr(&service);

    // Client swarm: dials the relay swarm; on the relay swarm's identify,
    // the client's identify handler reserves a circuit on the relay addr.
    let (handle, run) = start_client_node(actual_port, service.peer_id()).await;
    let client_peer_id = handle.local_peer_id().await;

    handle.dial(relay_addr).await.unwrap();
    assert!(
        wait_for_connection(&handle, service.peer_id(), TIMEOUT).await,
        "client swarm never connected to the relay swarm"
    );

    // The relay side observes the reservation for the client swarm
    assert!(
        wait_for_reservation(&service, client_peer_id, TIMEOUT).await,
        "relay side never observed ReservationReqAccepted from the client swarm"
    );

    run.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_circuit_carried_for_third_peer() {
    // Third node: the relay swarm
    let dir = unique_temp_dir();
    let config = RelaySwarmConfig {
        data_dir: dir.clone(),
        relay_port: 0,
advertise_host: std::net::Ipv4Addr::LOCALHOST,
    };
    let mut service = RelayService::new(config).unwrap();
    service.start().unwrap();

    let observed = wait_for_listen_addr(&service, TIMEOUT).await;
    let actual_port = tcp_port(&observed);
    let relay_addr = relay_dial_addr(&service);

    // Two client swarms, both connected to the relay swarm
    let (handle_a, run_a) = start_client_node(actual_port, service.peer_id()).await;
    let peer_a = handle_a.local_peer_id().await;
    let (handle_b, run_b) = start_client_node(actual_port, service.peer_id()).await;
    let peer_b = handle_b.local_peer_id().await;

    handle_a.dial(relay_addr.clone()).await.unwrap();
    handle_b.dial(relay_addr.clone()).await.unwrap();

    assert!(
        wait_for_connection(&handle_a, service.peer_id(), TIMEOUT).await,
        "client A never connected to the relay swarm"
    );
    assert!(
        wait_for_connection(&handle_b, service.peer_id(), TIMEOUT).await,
        "client B never connected to the relay swarm"
    );

    // Both clients hold a reservation on the relay swarm before A dials
    assert!(
        wait_for_reservation(&service, peer_a, TIMEOUT).await,
        "client A never reserved a circuit on the relay swarm"
    );
    assert!(
        wait_for_reservation(&service, peer_b, TIMEOUT).await,
        "client B never reserved a circuit on the relay swarm"
    );

    // A dials B's circuit multiaddr through the relay swarm
    let circuit = circuit_addr(&relay_addr, peer_b);
    handle_a.dial(circuit).await.unwrap();

    assert!(
        wait_for_connection(&handle_a, peer_b, TIMEOUT).await,
        "A never connected to B over the relay circuit"
    );

    assert!(
        wait_for_circuit(&service, peer_a, peer_b, TIMEOUT).await,
        "relay side never recorded the circuit A->B"
    );

    run_a.abort();
    run_b.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_relay_keypair_persisted() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_temp_dir();
    let config = RelaySwarmConfig {
        data_dir: dir.clone(),
        relay_port: 0,
advertise_host: std::net::Ipv4Addr::LOCALHOST,
    };

    let service_a = RelayService::new(config.clone()).unwrap();
    let peer_a = service_a.peer_id();
    let keypair_file = service_a.keypair_path();

    // Second construction against the same data dir must not create or
    // overwrite the file, and must derive the same relay PeerId.
    let service_b = RelayService::new(config.clone()).unwrap();
    let peer_b = service_b.peer_id();

    assert_eq!(
        peer_a, peer_b,
        "relay PeerId changed across restarts — keypair was not persisted"
    );

    let mode = std::fs::metadata(&keypair_file)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o600,
        "relay_keypair.bin has mode {:o}, expected 600",
        mode
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_relay_keypair_survives_torn_write() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_temp_dir();

    // Simulate a crashed previous generation's torn write: garbage left in a
    // tmp sibling whose pid is not the current process's (the current pid
    // cannot be 4294967295). RelayService::new must not trip over it.
    std::fs::write(
        dir.join(".relay_keypair.bin.tmp.4294967295"),
        b"torn garbage",
    )
    .unwrap();

    let config = RelaySwarmConfig {
        data_dir: dir.clone(),
        relay_port: 0,
        advertise_host: std::net::Ipv4Addr::LOCALHOST,
    };

    let service = RelayService::new(config.clone()).unwrap();
    let keypair_file = service.keypair_path();

    let mode = std::fs::metadata(&keypair_file)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o600,
        "relay_keypair.bin has mode {:o}, expected 600",
        mode
    );

    // Overwrite the final file with garbage → a fresh construction on the
    // same dir must fail with the stable corrupt-key error prefix.
    drop(service);
    std::fs::write(&keypair_file, b"not a keypair").unwrap();
    let err = match RelayService::new(config) {
        Ok(_) => panic!("expected corrupt keypair error, got Ok"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("corrupt relay keypair at "),
        "expected corrupt relay keypair error, got: {}",
        err
    );

    // (iii) Same-name stale tmp: a stale tmp sibling with this process's pid
    // prefix (the name a pid-reused first-start would leave behind) must not
    // break creation — the remove-and-retry path recovers. The tmp-name
    // counter is process-global and shared across the tests in this binary, so
    // pre-create a range of candidate names to guarantee a collision with the
    // one this construction generates.
    let dir3 = unique_temp_dir();
    let pid = std::process::id();
    for i in 0u64..16 {
        std::fs::write(
            dir3.join(format!(".relay_keypair.bin.tmp.{pid}.{i}")),
            b"torn garbage",
        )
        .unwrap();
    }
    let config3 = RelaySwarmConfig {
        data_dir: dir3.clone(),
        relay_port: 0,
        advertise_host: std::net::Ipv4Addr::LOCALHOST,
    };
    let service3 = RelayService::new(config3).unwrap();
    let keypair3 = service3.keypair_path();
    let mode3 = std::fs::metadata(&keypair3)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode3, 0o600,
        "relay_keypair.bin has mode {:o}, expected 600",
        mode3
    );
    drop(service3);
    let _ = std::fs::remove_dir_all(&dir3);

    // (iv) Concurrent adopt: two `RelayService::new` on a fresh dir must both
    // succeed and derive the SAME PeerId (the hard_link create-if-absent
    // guarantees a single winner; the loser adopts it). Which thread wins is
    // not deterministic and is not asserted.
    let dir4 = unique_temp_dir();
    let config4 = RelaySwarmConfig {
        data_dir: dir4.clone(),
        relay_port: 0,
        advertise_host: std::net::Ipv4Addr::LOCALHOST,
    };
    let config4b = config4.clone();
    let t1 = std::thread::spawn(move || {
        RelayService::new(config4b).map_err(|e| e.to_string())
    });
    let t2 = std::thread::spawn(move || RelayService::new(config4).map_err(|e| e.to_string()));
    let s1 = t1.join().expect("concurrent new #1 panicked").unwrap();
    let s2 = t2.join().expect("concurrent new #2 panicked").unwrap();
    assert_eq!(
        s1.peer_id(),
        s2.peer_id(),
        "concurrent first-starts must derive the same relay PeerId"
    );
    let keypair4 = s1.keypair_path();
    let mode4 = std::fs::metadata(&keypair4)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode4, 0o600,
        "relay_keypair.bin has mode {:o}, expected 600",
        mode4
    );
    drop(s1);
    drop(s2);
    let _ = std::fs::remove_dir_all(&dir4);

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Stage 2: relay circuit bounds (issue C, E, F)
// ---------------------------------------------------------------------------

/// Test config for a plain node (no relay swarm).
fn test_network_config() -> NetworkConfig {
    NetworkConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        enable_mdns: false,
        ..Default::default()
    }
}

/// Wait (bounded) until `handle` reports at least one listener.
async fn wait_for_listeners(handle: &P2PHandle, timeout: Duration) -> Vec<Multiaddr> {
    let deadline = Instant::now() + timeout;
    loop {
        let listeners = handle.listeners().await;
        if !listeners.is_empty() {
            return listeners;
        }
        assert!(
            Instant::now() < deadline,
            "node did not report any listeners within {:?}",
            timeout
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Start A (relay under test) and the CREATE-sender node(s) B and C as real
/// P2PNodes. A hosts the handler under test; B and C are real connected
/// peers of A, so the CREATED send_cell in handle_create_cell succeeds and
/// accepted CREATEs return Ok(()).
struct RelayTestContext {
    handler: RelayHandler,
    peer_b: PeerId,
    peer_c: Option<PeerId>,
    runs: Vec<tokio::task::JoinHandle<()>>,
    _event_rx: tokio::sync::mpsc::UnboundedReceiver<P2PEvent>,
}

impl Drop for RelayTestContext {
    fn drop(&mut self) {
        for run in &self.runs {
            run.abort();
        }
    }
}

async fn start_relay_test_context(with_c: bool, limits: RelayLimits) -> RelayTestContext {
    // Node A: the relay under test. The run task must be spawned right
    // after start(), before any handle command is sent.
    let (mut node_a, handle_a) = P2PNode::new(test_network_config()).await.unwrap();
    node_a.start().await.unwrap();
    let a_run = tokio::spawn(async move {
        let _ = node_a.run().await;
    });
    let a_peer_id = tokio::time::timeout(Duration::from_secs(10), handle_a.local_peer_id())
        .await
        .expect("node A local_peer_id timed out");
    let a_listeners = tokio::time::timeout(
        Duration::from_secs(10),
        wait_for_listeners(&handle_a, Duration::from_secs(10)),
    )
    .await
    .expect("node A listeners timed out");
    let a_addr = format!("{}/p2p/{}", a_listeners[0], a_peer_id)
        .parse::<Multiaddr>()
        .unwrap();

    // Node B: CREATE sender; dials A.
    let (mut node_b, handle_b) = P2PNode::new(test_network_config()).await.unwrap();
    node_b.start().await.unwrap();
    let b_run = tokio::spawn(async move {
        let _ = node_b.run().await;
    });
    let b_peer_id = tokio::time::timeout(Duration::from_secs(10), handle_b.local_peer_id())
        .await
        .expect("node B local_peer_id timed out");
    tokio::time::timeout(Duration::from_secs(10), handle_b.dial(a_addr.clone()))
        .await
        .expect("node B dial timed out")
        .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_secs(10),
            wait_for_connection(&handle_b, a_peer_id, Duration::from_secs(10))
        )
        .await
        .unwrap_or(false),
        "node B never connected to node A"
    );

    // Node C (optional): CREATE sender; dials A.
    let (peer_c, c_run) = if with_c {
        let (mut node_c, handle_c) = P2PNode::new(test_network_config()).await.unwrap();
        node_c.start().await.unwrap();
        let c_run = tokio::spawn(async move {
            let _ = node_c.run().await;
        });
        let c_peer_id = tokio::time::timeout(Duration::from_secs(10), handle_c.local_peer_id())
            .await
            .expect("node C local_peer_id timed out");
        tokio::time::timeout(Duration::from_secs(10), handle_c.dial(a_addr))
            .await
            .expect("node C dial timed out")
            .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_secs(10),
                wait_for_connection(&handle_c, a_peer_id, Duration::from_secs(10))
            )
            .await
            .unwrap_or(false),
            "node C never connected to node A"
        );
        (Some(c_peer_id), Some(c_run))
    } else {
        (None, None)
    };

    let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel::<P2PEvent>();
    let handler = RelayHandler::new(
        handle_a.clone(),
        handle_a.cell_reception(),
        ExitNode::new(),
        event_tx,
        tokio::time::timeout(Duration::from_secs(10), handle_a.local_peer_id())
            .await
            .expect("node A local_peer_id timed out"),
        Duration::from_secs(5),
    )
    .with_limits(limits);

    let mut runs = vec![a_run, b_run];
    if let Some(c_run) = c_run {
        runs.push(c_run);
    }

    RelayTestContext {
        handler,
        peer_b: b_peer_id,
        peer_c,
        runs,
        _event_rx: event_rx,
    }
}

/// Build a CREATE cell with a fresh ML-KEM-768 keypair, mirroring
/// circuit_builder.rs (fields onion/cells.rs:218-230).
fn create_cell(id: u32) -> Cell {
    let (public_key, _secret_key) = MlKem768::keygen().unwrap();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let create_payload = CreatePayload {
        mlkem_public_key: public_key.as_bytes().to_vec(),
        handshake_type: HandshakeType::MlKem768,
        ephemeral_peer_id: None,
        timestamp,
    };
    Cell::from_payload(id, CellCommand::Create, &create_payload).unwrap()
}

/// Send a CREATE cell with a bounded timeout so a hang surfaces as a
/// failure instead of a stall.
async fn send_create(handler: &RelayHandler, id: u32, peer: PeerId) -> Result<(), OnionError> {
    tokio::time::timeout(
        Duration::from_secs(10),
        handler.handle_create_cell(create_cell(id), peer),
    )
    .await
    .expect("handle_create_cell timed out")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_relay_circuit_table_bounded() {
    let limits = RelayLimits {
        max_circuits: 4,
        max_circuits_per_peer: 2,
        ..Default::default()
    };
    let ctx = start_relay_test_context(true, limits).await;
    let peer_c = ctx.peer_c.expect("node C started");

    // B: ids 1, 2 accepted (per-peer cap 2); id 3 rejected (per-peer cap).
    assert!(send_create(&ctx.handler, 1, ctx.peer_b).await.is_ok());
    assert!(send_create(&ctx.handler, 2, ctx.peer_b).await.is_ok());
    let err = send_create(&ctx.handler, 3, ctx.peer_b).await.unwrap_err();
    assert!(
        matches!(err, OnionError::ResourceLimit(_)),
        "expected ResourceLimit for B id 3, got {:?}",
        err
    );

    // C: ids 3, 4 accepted; id 5 rejected (total cap 4).
    assert!(send_create(&ctx.handler, 3, peer_c).await.is_ok());
    assert!(send_create(&ctx.handler, 4, peer_c).await.is_ok());
    let err = send_create(&ctx.handler, 5, peer_c).await.unwrap_err();
    assert!(
        matches!(err, OnionError::ResourceLimit(_)),
        "expected ResourceLimit for C id 5, got {:?}",
        err
    );

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), ctx.handler.circuit_count())
            .await
            .expect("circuit_count timed out"),
        4
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_relay_create_rate_limited() {
    let limits = RelayLimits {
        creates_per_minute_per_peer: 3,
        ..Default::default()
    };
    let ctx = start_relay_test_context(false, limits).await;

    // B: ids 1..3 accepted; id 4 rejected (rate limit).
    assert!(send_create(&ctx.handler, 1, ctx.peer_b).await.is_ok());
    assert!(send_create(&ctx.handler, 2, ctx.peer_b).await.is_ok());
    assert!(send_create(&ctx.handler, 3, ctx.peer_b).await.is_ok());
    let err = send_create(&ctx.handler, 4, ctx.peer_b).await.unwrap_err();
    assert!(
        matches!(err, OnionError::ResourceLimit(_)),
        "expected ResourceLimit for B id 4, got {:?}",
        err
    );

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), ctx.handler.circuit_count())
            .await
            .expect("circuit_count timed out"),
        3
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sweep_removes_idle_circuits() {
    // (i) idle sweep: last_activity beyond max_idle.
    let limits = RelayLimits {
        max_idle: Duration::from_millis(50),
        ..Default::default()
    };
    let ctx = start_relay_test_context(false, limits).await;
    assert!(send_create(&ctx.handler, 1, ctx.peer_b).await.is_ok());
    assert!(send_create(&ctx.handler, 2, ctx.peer_b).await.is_ok());
    tokio::time::sleep(Duration::from_millis(150)).await;
    tokio::time::timeout(Duration::from_secs(10), ctx.handler.sweep_idle_circuits())
        .await
        .expect("sweep_idle_circuits timed out");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), ctx.handler.circuit_count())
            .await
            .expect("circuit_count timed out"),
        0
    );

    // (ii) duration sweep: created_at beyond max_circuit_duration only
    // (max_idle default 120 s, so only created_at triggers).
    let limits = RelayLimits {
        max_circuit_duration: Duration::from_millis(50),
        ..Default::default()
    };
    let ctx = start_relay_test_context(false, limits).await;
    assert!(send_create(&ctx.handler, 1, ctx.peer_b).await.is_ok());
    tokio::time::sleep(Duration::from_millis(150)).await;
    tokio::time::timeout(Duration::from_secs(10), ctx.handler.sweep_idle_circuits())
        .await
        .expect("sweep_idle_circuits timed out");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), ctx.handler.circuit_count())
            .await
            .expect("circuit_count timed out"),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_relay_admission_atomic_under_concurrency() {
    // Mutation check for the next reviewer: disabling the late write-lock
    // re-check in `handle_create_cell` (onion/relay_handler.rs) makes this
    // test fail — several of the 8 in-flight CREATEs from one peer would
    // then be admitted past the per-peer cap of 4.
    //
    // Skip LOUDLY (instead of passing vacuously) when the CREATEs cannot
    // actually overlap: with fewer than 2 OS threads the early gate in
    // `admit_create` sees every prior insert before the next CREATE starts,
    // so the late re-check is never exercised. A plain `return` here would
    // report as a pass — exactly the vacuous skip this guard exists to
    // prevent — so the default is to fail loudly; setting
    // QUDAG_RELAY_ADMISSION_ALLOW_SERIAL opts into a deliberate, visible
    // serial skip instead.
    if std::thread::available_parallelism().map_or(0, |n| n.get()) < 2 {
        if std::env::var("QUDAG_RELAY_ADMISSION_ALLOW_SERIAL").is_ok() {
            eprintln!("skipping test_relay_admission_atomic_under_concurrency: QUDAG_RELAY_ADMISSION_ALLOW_SERIAL is set and < 2 CPUs are available, so the CREATEs cannot overlap");
            return;
        }
        panic!("insufficient parallelism for admission-overlap test; set QUDAG_RELAY_ADMISSION_ALLOW_SERIAL=1 to run serially");
    }

    let limits = RelayLimits {
        max_circuits_per_peer: 4,
        max_circuits: 128,
        creates_per_minute_per_peer: 30,
        ..Default::default()
    };
    let ctx = start_relay_test_context(false, limits).await;

    // Eight CREATEs from the SAME peer B in flight at once. The early gate in
    // admit_create cannot see inserts still inside ML-KEM encapsulation, so
    // several tasks clear it before any insert lands; only the write-lock
    // re-check in handle_create_cell holds the per-peer bound.
    let mut joins = Vec::new();
    for id in 1u32..=8 {
        let handler = ctx.handler.clone();
        let peer = ctx.peer_b;
        joins.push(tokio::spawn(async move {
            send_create(&handler, id, peer).await
        }));
    }

    let results = tokio::time::timeout(Duration::from_secs(30), async {
        let mut out = Vec::new();
        for join in joins {
            out.push(join.await.expect("spawned CREATE task panicked"));
        }
        out
    })
    .await
    .expect("waiting for the CREATE tasks timed out");

    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let limited = results
        .iter()
        .filter(|r| matches!(r, Err(OnionError::ResourceLimit(_))))
        .count();

    assert!(
        ok_count <= 4,
        "per-peer cap of 4 overshot: {} CREATEs admitted",
        ok_count
    );
    assert!(
        limited >= 4,
        "expected >= 4 ResourceLimit rejections, got {} ({} Ok)",
        limited,
        ok_count
    );
    assert_eq!(
        ok_count,
        tokio::time::timeout(Duration::from_secs(10), ctx.handler.circuit_count())
            .await
            .expect("circuit_count timed out"),
        "admitted CREATEs must equal the tracked circuit count"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sweep_runs_without_create_traffic() {
    // The background sweep task (not the CREATE path) must reap idle
    // circuits on a quiet node.
    let limits = RelayLimits {
        max_idle: Duration::from_millis(50),
        ..Default::default()
    };
    let ctx = start_relay_test_context(false, limits).await;

    let sweep = Arc::new(ctx.handler.clone()).start_sweep_task();
    assert!(send_create(&ctx.handler, 1, ctx.peer_b).await.is_ok());
    assert!(send_create(&ctx.handler, 2, ctx.peer_b).await.is_ok());

    // No direct sweep_idle_circuits() call: the periodic task must do it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), ctx.handler.circuit_count())
            .await
            .expect("circuit_count timed out"),
        0
    );
    sweep.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_extend_refreshes_last_activity() {
    // Long max_idle so the only activity refresh under test is the
    // EXTEND-receipt touch.
    let limits = RelayLimits {
        max_idle: Duration::from_secs(10),
        ..Default::default()
    };
    // No node C: the EXTEND's next hop below is a random PeerId that is NOT
    // connected to the relay node, so no CREATED can ever arrive and the
    // pre-existing post-CREATED assignment (c.last_activity = Instant::now()
    // in extend_circuit) is never reached. The EXTEND-receipt touch
    // (touch_last_activity, right after the circuit snapshot) is the ONLY
    // thing that can move last_activity forward.
    //
    // Mutation check: commenting out that receipt touch in extend_circuit
    // (onion/relay_handler.rs) MUST make this test fail.
    let ctx = start_relay_test_context(false, limits).await;
    let peer_b = ctx.peer_b;

    assert!(send_create(&ctx.handler, 1, peer_b).await.is_ok());
    let t0 = tokio::time::timeout(Duration::from_secs(10), ctx.handler.circuit_last_activity(1))
        .await
        .expect("circuit_last_activity timed out")
        .expect("circuit 1 not tracked");
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Drive an EXTEND at the handler from B toward a next hop that is NOT
    // connected to the relay node. The relay's CREATE send to that peer
    // errors (or the ~5 s CREATED wait times out); either way the
    // post-CREATED last_activity assignment is unreachable, so the receipt
    // touch is the only thing that can move last_activity forward.
    let unreachable_next_hop =
        PeerId::from(libp2p::identity::Keypair::generate_ed25519().public());
    let (public_key, _secret_key) = MlKem768::keygen().unwrap();
    let extend_payload = ExtendPayload {
        next_hop: unreachable_next_hop.to_bytes(),
        next_hop_addr: String::new(),
        mlkem_public_key: public_key.as_bytes().to_vec(),
        handshake_type: HandshakeType::MlKem768,
        ephemeral_peer_id: None,
    };
    let extend_cell = Cell::from_payload(1, CellCommand::Extend, &extend_payload).unwrap();
    let handler = ctx.handler.clone();
    let extend_task = tokio::spawn(async move {
        let _ = handler.handle_cell(extend_cell, peer_b).await;
    });

    tokio::time::sleep(Duration::from_millis(150)).await;
    let t1 = tokio::time::timeout(Duration::from_secs(10), ctx.handler.circuit_last_activity(1))
        .await
        .expect("circuit_last_activity timed out")
        .expect("circuit 1 not tracked");
    assert!(t1 > t0, "EXTEND receipt did not refresh last_activity");
    extend_task.abort();
}
