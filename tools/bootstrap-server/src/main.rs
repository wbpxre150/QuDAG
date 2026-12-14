//! Unsigned, fail-closed HTTP bootstrap service for QuDAG.
//!
//! Wires the config, keystore, libp2p swarm (identify + ping + kad), health
//! registry, connection keeper, and axum HTTP server together.

use clap::Parser;
use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;

use qudag_bootstrap_server::config::{Args, BootstrapServerConfig};
use qudag_bootstrap_server::connection_keeper::run_connection_keeper;
use qudag_bootstrap_server::dht_manager::{
    build_advertise_multiaddr, build_swarm, run_swarm, DhtCommand,
};
use qudag_bootstrap_server::health_registry::HealthRegistry;
use qudag_bootstrap_server::key_store::load_or_create_p2p_keypair;
use qudag_bootstrap_server::server::{router, AppState};

/// Minimal shape of an upstream bootstrap response for `--bootstrap-url`
/// chaining. Defined locally — qudag-network dev-depends on this crate, so
/// importing its types here would be a dependency cycle.
#[derive(Deserialize)]
struct UpstreamBootstrapResponse {
    peers: Vec<String>,
}

/// Parse a seed multiaddr, requiring a `/p2p/<PeerId>` component.
fn parse_seed(raw: &str) -> Result<(PeerId, Multiaddr), String> {
    let addr: Multiaddr = raw.parse().map_err(|_| {
        format!(
            "seed '{}' is not a valid multiaddr; expected /ip4/<ip>/tcp/<port>/p2p/<peer-id>",
            raw
        )
    })?;
    let peer_id = addr
        .iter()
        .find_map(|proto| match proto {
            Protocol::P2p(pid) => Some(pid),
            _ => None,
        })
        .ok_or_else(|| {
            format!(
                "seed '{}' has no /p2p/<peer-id> component; expected /ip4/<ip>/tcp/<port>/p2p/<peer-id>",
                raw
            )
        })?;
    Ok((peer_id, addr))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Args::parse();
    let config = BootstrapServerConfig::from_args(&args);

    tracing_subscriber::fmt()
        .with_env_filter(&config.log_level)
        .init();

    tracing::info!("Starting QuDAG bootstrap server");

    // Load-or-create the persisted p2p keypair
    let p2p_keypair = load_or_create_p2p_keypair(&config.data_dir)?;
    let server_peer_id = PeerId::from(p2p_keypair.public());
    tracing::info!("Bootstrap server PeerID: {}", server_peer_id);

    // Our own advertised address: fixed from --advertise-host when given,
    // otherwise learned from identify's observed address inside run_swarm.
    let own_advertised_addr = Arc::new(tokio::sync::RwLock::new(None));
    let advertise_fixed = args.advertise_host.is_some();
    if let Some(host) = &args.advertise_host {
        let addr = build_advertise_multiaddr(host, config.p2p_port, server_peer_id)
            .map_err(|e| format!("invalid --advertise-host '{}': {}", host, e))?;
        tracing::info!("Advertising own address: {}", addr);
        *own_advertised_addr.write().await = Some(addr);
    }

    // Build the libp2p swarm (identify + ping + kad) for peer health.
    // The listen address is never advertised.
    let (mut swarm, _listen_multiaddr) = build_swarm(p2p_keypair, config.p2p_port)?;

    // Seeds: repeatable --peer plus --bootstrap-url chaining (best-effort
    // fetch; a malformed seed is a startup error).
    let mut seeds: Vec<(PeerId, Multiaddr)> = Vec::new();
    for raw in &args.peer {
        seeds.push(parse_seed(raw)?);
    }
    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    for url in &args.bootstrap_url {
        match http_client.get(url).send().await {
            Ok(resp) => match resp.json::<UpstreamBootstrapResponse>().await {
                Ok(body) => {
                    for peer in body.peers {
                        seeds.push(parse_seed(&peer)?);
                    }
                }
                Err(e) => tracing::warn!("--bootstrap-url {}: bad response: {}", url, e),
            },
            Err(e) => tracing::warn!("--bootstrap-url {}: fetch failed: {}", url, e),
        }
    }

    // Seed the DHT: add the seed addresses, dial them, then run one bootstrap
    // query. This happens before run_swarm is spawned, so the swarm is moved
    // into the task already seeded.
    for (peer_id, addr) in &seeds {
        swarm.behaviour_mut().kademlia.add_address(peer_id, addr.clone());
    }
    for (_peer_id, addr) in &seeds {
        if let Err(e) = swarm.dial(addr.clone()) {
            tracing::warn!("Failed to dial seed {}: {}", addr, e);
        }
    }
    match swarm.behaviour_mut().kademlia.bootstrap() {
        Ok(_) => tracing::info!("kademlia bootstrap query started"),
        Err(e) => tracing::warn!("kademlia bootstrap skipped ({}); continuing to serve", e),
    }

    // Health registry (async lock shared between swarm task and HTTP handlers)
    let health_registry = Arc::new(tokio::sync::RwLock::new(HealthRegistry::with_threshold(
        config.bootstrap_mode_threshold,
    )));

    // Spawn the swarm event loop
    let swarm_registry = health_registry.clone();
    let (command_tx, command_rx) = tokio::sync::mpsc::unbounded_channel::<DhtCommand>();
    let own_addr_for_swarm = own_advertised_addr.clone();
    let swarm_task = tokio::spawn(async move {
        run_swarm(swarm, swarm_registry, command_rx, own_addr_for_swarm, advertise_fixed).await;
    });

    // Spawn the keep-alive / reconnection task
    let keeper_registry = health_registry.clone();
    let keeper_task = tokio::spawn(async move {
        run_connection_keeper(
            keeper_registry,
            command_tx,
            Duration::from_secs(config.keepalive_interval_secs),
        )
        .await;
    });

    // Spawn the periodic peer-decay task
    let decay_registry = health_registry.clone();
    let decay_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(config.decay_interval_secs));
        loop {
            interval.tick().await;
            let mut registry = decay_registry.write().await;
            registry.decay(config.stale_peer_timeout_secs);
        }
    });

    // HTTP server state
    let state = Arc::new(AppState {
        health_registry: health_registry.clone(),
        server_peer_id,
        own_advertised_addr,
        ttl_seconds: config.ttl_seconds,
    });

    // Readiness line — grep'd by testers, keep the exact substring
    tracing::info!(
        "bootstrap server listening on http://0.0.0.0:{}",
        config.http_port
    );

    let app = router(state);
    let listener = tokio::net::TcpListener::bind((config.http_listen_addr.as_str(), config.http_port)).await?;

    axum::serve(listener, app).await?;

    // Clean shutdown (Ctrl-C handled by the default SIGINT handler exiting)
    swarm_task.abort();
    keeper_task.abort();
    decay_task.abort();

    Ok(())
}