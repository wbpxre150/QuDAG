//! ML-DSA-signed, fail-closed HTTP bootstrap service for QuDAG.
//!
//! Wires the config, keystore, libp2p swarm (identify + ping + kad), health
//! registry, connection keeper, and axum HTTP server together.

use clap::Parser;
use libp2p::PeerId;
use std::sync::Arc;
use std::time::Duration;

use qudag_bootstrap_server::config::{Args, BootstrapServerConfig};
use qudag_bootstrap_server::connection_keeper::run_connection_keeper;
use qudag_bootstrap_server::dht_manager::{build_swarm, run_swarm, DhtCommand};
use qudag_bootstrap_server::health_registry::HealthRegistry;
use qudag_bootstrap_server::key_store::{load_or_create_p2p_keypair, load_or_create_signing_keypair};
use qudag_bootstrap_server::server::{router, AppState};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Args::parse();
    let config = BootstrapServerConfig::from_args(&args);

    tracing_subscriber::fmt()
        .with_env_filter(&config.log_level)
        .init();

    tracing::info!("Starting QuDAG bootstrap server");

    // Load-or-create the persisted keypairs
    let signing_keypair = Arc::new(load_or_create_signing_keypair(&config.data_dir)?);
    let p2p_keypair = load_or_create_p2p_keypair(&config.data_dir)?;
    let server_peer_id = PeerId::from(p2p_keypair.public());
    tracing::info!("Bootstrap server PeerID: {}", server_peer_id);

    // Build the libp2p swarm (identify + ping + kad) for peer health
    let (swarm, listen_multiaddr) = build_swarm(p2p_keypair, config.p2p_port)?;
    let server_multiaddrs = vec![listen_multiaddr];

    // Health registry (async lock shared between swarm task and HTTP handlers)
    let health_registry = Arc::new(tokio::sync::RwLock::new(HealthRegistry::with_threshold(
        config.bootstrap_mode_threshold,
    )));

    // Spawn the swarm event loop
    let swarm_registry = health_registry.clone();
    let (command_tx, command_rx) = tokio::sync::mpsc::unbounded_channel::<DhtCommand>();
    let swarm_task = tokio::spawn(async move {
        run_swarm(swarm, swarm_registry, command_rx).await;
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
        server_multiaddrs,
        signing_keypair: signing_keypair.clone(),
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
