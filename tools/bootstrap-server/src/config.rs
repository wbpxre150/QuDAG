//! CLI arguments and runtime configuration for the bootstrap server.

use clap::Parser;
use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use std::path::PathBuf;

/// Fixed HTTP listen address. The readiness log line and `/bootstrap` clients
/// both rely on the server always binding this address.
pub const HTTP_LISTEN_ADDR: &str = "0.0.0.0";

/// Command-line arguments for the bootstrap server.
#[derive(Parser, Debug, Clone)]
#[command(name = "qudag-bootstrap-server", about = "Unsigned, fail-closed HTTP bootstrap service for QuDAG", long_about = None)]
pub struct Args {
    /// HTTP port to listen on
    #[arg(long, default_value = "8080")]
    pub http_port: u16,

    /// libp2p swarm port
    #[arg(long, default_value = "4001")]
    pub p2p_port: u16,

    /// Data directory for persisted keys (created on first start; defaults to ./data)
    #[arg(long)]
    pub data_dir: Option<PathBuf>,

    /// Log level (trace, debug, info, warn, error)
    #[arg(long, default_value = "info")]
    pub log_level: String,

    /// TTL (seconds) advertised in /bootstrap responses (from config, not hardcoded)
    #[arg(long, default_value = "300")]
    pub ttl_seconds: u64,

    /// Number of connected peers required before leaving bootstrap mode
    #[arg(long, default_value = "10")]
    pub bootstrap_mode_threshold: usize,

    /// Host/IP literal or DNS name advertised as this server's own address
    /// (unspecified addresses 0.0.0.0/:: are rejected at startup)
    #[arg(long)]
    pub advertise_host: Option<String>,

    /// Seed peer multiaddr, e.g. /ip4/127.0.0.1/tcp/18230/p2p/<peer-id>
    /// (repeatable)
    #[arg(long)]
    pub peer: Vec<String>,

    /// Upstream bootstrap HTTP URL to chain seeds from, e.g.
    /// http://host:port/bootstrap (repeatable, best-effort)
    #[arg(long)]
    pub bootstrap_url: Vec<String>,
}

/// Parse a seed multiaddr, requiring a `/p2p/<PeerId>` component.
///
/// Operator-supplied `--peer` values treat a parse failure as a hard startup
/// error; `--bootstrap-url` upstream entries are warn+skipped by the binary.
pub fn parse_seed(raw: &str) -> Result<(PeerId, Multiaddr), String> {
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

/// Runtime configuration for the bootstrap server.
#[derive(Debug, Clone)]
pub struct BootstrapServerConfig {
    /// HTTP listen address
    pub http_listen_addr: String,
    /// HTTP port
    pub http_port: u16,
    /// libp2p listen port
    pub p2p_port: u16,
    /// Data directory for persisted keys
    pub data_dir: PathBuf,
    /// Log level filter
    pub log_level: String,
    /// TTL (seconds) advertised in /bootstrap responses
    pub ttl_seconds: u64,
    /// Number of connected peers required before leaving bootstrap mode
    pub bootstrap_mode_threshold: usize,
    /// How often to run peer decay (seconds)
    pub decay_interval_secs: u64,
    /// Peers not seen for this long (seconds) are removed by decay
    pub stale_peer_timeout_secs: u64,
    /// How often the connection keeper runs (seconds)
    pub keepalive_interval_secs: u64,
}

impl BootstrapServerConfig {
    /// Build the runtime configuration from parsed CLI arguments.
    pub fn from_args(args: &Args) -> Self {
        Self {
            http_listen_addr: HTTP_LISTEN_ADDR.to_string(),
            http_port: args.http_port,
            p2p_port: args.p2p_port,
            data_dir: args.data_dir.clone().unwrap_or_else(|| PathBuf::from("./data")),
            log_level: args.log_level.clone(),
            ttl_seconds: args.ttl_seconds,
            bootstrap_mode_threshold: args.bootstrap_mode_threshold,
            decay_interval_secs: 300,
            stale_peer_timeout_secs: 1800,
            keepalive_interval_secs: 300,
        }
    }
}
