//! Stage 8 tests: every node relays.
//!
//! - `test_reservation_accepted_on_relay_swarm` — a client swarm dials a node's
//!   relay swarm and reserves on it; the relay side observes `ReservationReqAccepted`.
//! - `test_circuit_carried_for_third_peer` — two client swarms connect through a
//!   third node's relay swarm over a relay circuit.
//! - `test_relay_keypair_persisted` — the relay keypair is persisted and the
//!   relay PeerId is identical across restarts.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use libp2p::core::multiaddr::{Multiaddr, Protocol};
use libp2p::PeerId;
use qudag_network::p2p::{NetworkConfig, P2PHandle, P2PNode};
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
/// ephemeral, as in production (the relay swarm owns the long-lived identity).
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
