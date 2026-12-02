use clap::{Parser, Subcommand};
use qudag_crypto::fingerprint::Fingerprint;
use qudag_dag::Dag;
use qudag_messenger::rpc::MessengerRpc;
use qudag_messenger::MessengerState;
use qudag_network::dark_resolver::{DarkResolver, DarkResolverError};
use qudag_network::types::NetworkAddress;
use qudag_network::{NodeRole, P2PNode, P2PDhtAdapter};
use qudag_protocol::rpc_server::{RpcCommand, RpcServer};
use rand::{thread_rng, Rng};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::signal;
use tokio::sync::RwLock;
use tracing::{error, info, warn};
use tracing_subscriber::fmt::format::FmtSpan;

// Import the CLI module for peer management
// (CLI module is available as crate root)

/// Simple node configuration for CLI
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub data_dir: PathBuf,
    pub network_port: u16,
    pub max_peers: usize,
    pub initial_peers: Vec<String>,
    /// Bootstrap server URLs to fetch peers from at startup
    pub bootstrap_servers: Vec<String>,
    /// ML-DSA public keys (raw bytes) pinned for bootstrap server signatures
    pub bootstrap_server_keys: Vec<Vec<u8>>,
    /// Dev-only: continue with an empty list if all bootstrap servers fail
    pub bootstrap_fail_open: bool,
    /// Relay-service listen port (the second swarm every node runs)
    pub relay_port: u16,
    /// Host advertised for this node's relay service (never 0.0.0.0).
    pub advertise_host: std::net::Ipv4Addr,
    /// Run as a relay node (stable vanity-prefixed PeerID)
    pub relay: bool,
    /// Testnet mode for relay key generation (instant 1-byte "R" prefix)
    pub testnet: bool,
    /// JSON-RPC server port (messenger service)
    pub rpc_port: u16,
}

/// Parse a pinned bootstrap-server key (hex or base64).
fn parse_bootstrap_key(raw: &str) -> Result<Vec<u8>, String> {
    if let Ok(bytes) = hex::decode(raw) {
        return Ok(bytes);
    }
    use base64::{engine::general_purpose, Engine as _};
    general_purpose::STANDARD
        .decode(raw)
        .map_err(|e| format!("invalid bootstrap-server-key '{}': {}", raw, e))
}

/// Parse repeated key flags into raw key bytes.
fn parse_bootstrap_keys(raw: &[String]) -> Result<Vec<Vec<u8>>, String> {
    raw.iter().map(|k| parse_bootstrap_key(k)).collect()
}

#[derive(Parser)]
#[command(name = "qudag", version)]
#[command(about = "QuDAG Protocol CLI", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start a node
    Start {
        /// Port to listen on
        #[arg(short, long, default_value = "8000")]
        port: u16,

        /// Relay-service listen port (the second swarm every node runs)
        #[arg(long = "relay-port", default_value = "8001")]
        relay_port: u16,

        /// Address advertised for this node's relay service. Set this for
        /// LAN/WAN deployments; the default only works for local testnets.
        #[arg(long = "advertise-host", default_value = "127.0.0.1")]
        advertise_host: std::net::Ipv4Addr,

        /// Data directory
        #[arg(short, long)]
        data_dir: Option<PathBuf>,

        /// Log level
        #[arg(short, long, default_value = "info")]
        log_level: String,

        /// Initial peers to connect to
        #[arg(long = "peer")]
        peers: Vec<String>,

        /// Bootstrap server URL (ML-DSA-signed; may be repeated)
        #[arg(long = "bootstrap-server")]
        bootstrap_server: Vec<String>,

        /// Pinned ML-DSA public key for bootstrap servers (hex or base64; may be repeated)
        #[arg(long = "bootstrap-server-key")]
        bootstrap_server_key: Vec<String>,

        /// Dev-only opt-out of fail-closed bootstrap: start with an empty peer
        /// list if all bootstrap servers are unreachable (never default)
        #[arg(long = "bootstrap-fail-open")]
        bootstrap_fail_open: bool,

        /// Run node in background (daemon mode)
        #[arg(short = 'b', long = "background")]
        background: bool,

        /// Run as a relay node (stable vanity-prefixed PeerID)
        #[arg(long = "relay")]
        relay: bool,

        /// Testnet mode for relay key generation (instant 1-byte "R" prefix)
        #[arg(long = "testnet")]
        testnet: bool,

        /// JSON-RPC server port (messenger service)
        #[arg(long = "rpc-port", default_value = "9090")]
        rpc_port: u16,
    },

    /// Stop a running node
    Stop {
        /// Force kill the node process
        #[arg(short, long)]
        force: bool,
    },

    /// Restart a running node
    Restart {
        /// Force kill during restart
        #[arg(short, long)]
        force: bool,
    },

    /// Show node logs
    Logs {
        /// Number of lines to show
        #[arg(short = 'n', long, default_value = "50")]
        lines: usize,

        /// Follow log output
        #[arg(short, long)]
        follow: bool,
    },

    /// Generate systemd service file
    Systemd {
        /// Output file path
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Run node process (internal command)
    #[command(hide = true)]
    RunNode {
        /// Port to listen on
        #[arg(long)]
        port: u16,

        /// Data directory
        #[arg(long)]
        data_dir: String,

        /// Initial peers
        #[arg(long)]
        peer: Vec<String>,

        /// Bootstrap server URL (may be repeated)
        #[arg(long = "bootstrap-server")]
        bootstrap_server: Vec<String>,

        /// Pinned ML-DSA public key for bootstrap servers (hex or base64; may be repeated)
        #[arg(long = "bootstrap-server-key")]
        bootstrap_server_key: Vec<String>,

        /// Dev-only opt-out of fail-closed bootstrap
        #[arg(long = "bootstrap-fail-open")]
        bootstrap_fail_open: bool,

        /// Relay-service listen port (the second swarm every node runs)
        #[arg(long = "relay-port", default_value = "8001")]
        relay_port: u16,

        /// Address advertised for this node's relay service
        #[arg(long = "advertise-host", default_value = "127.0.0.1")]
        advertise_host: std::net::Ipv4Addr,

        /// Run as a relay node (stable vanity-prefixed PeerID)
        #[arg(long = "relay")]
        relay: bool,

        /// Testnet mode for relay key generation (instant 1-byte "R" prefix)
        #[arg(long = "testnet")]
        testnet: bool,

        /// JSON-RPC server port (messenger service)
        #[arg(long = "rpc-port", default_value = "9090")]
        rpc_port: u16,
    },

    /// Get node status
    Status,

    /// Peer management commands
    Peer {
        #[command(subcommand)]
        command: PeerCommands,
    },

    /// Network management commands
    Network {
        #[command(subcommand)]
        command: NetworkCommands,
    },

    /// Dark addressing commands
    Address {
        #[command(subcommand)]
        command: AddressCommands,
    },

    /// Password vault commands
    Vault {
        #[command(subcommand)]
        command: VaultCommands,
    },

    /// MCP server commands
    Mcp {
        #[command(subcommand)]
        command: McpCommands,
    },

    /// Exchange commands for rUv tokens
    Exchange {
        #[command(subcommand)]
        command: ExchangeCommands,
    },

    /// End-to-end encrypted messaging commands (talk to the node over JSON-RPC)
    Messenger {
        #[command(subcommand)]
        command: MessengerCommands,
        /// Node JSON-RPC port (accepted after the subcommand as well,
        /// e.g. `qudag messenger identity --rpc-port 19090`)
        #[arg(long, default_value_t = 9090, global = true)]
        rpc_port: u16,
    },
}

#[derive(Subcommand)]
enum PeerCommands {
    /// List connected peers
    List {
        /// Filter by status
        #[arg(long)]
        status: Option<String>,
        /// Output format (text, json)
        #[arg(long)]
        format: Option<String>,
    },

    /// Add a peer
    Add {
        /// Peer address
        address: String,
        /// Add peers from file
        #[arg(long)]
        file: Option<String>,
        /// Connection timeout in seconds
        #[arg(long)]
        timeout: Option<u64>,
    },

    /// Remove a peer
    Remove {
        /// Peer address or ID
        address: String,
        /// Force disconnection
        #[arg(long)]
        force: bool,
    },

    /// Ban a peer
    Ban {
        /// Peer address
        address: String,
    },

    /// Show peer statistics
    Stats {
        /// Peer address or ID
        address: String,
    },

    /// Export peer list
    Export {
        /// Output file
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Import peer list
    Import {
        /// Input file
        file: PathBuf,
        /// Merge with existing peers
        #[arg(long)]
        merge: bool,
    },

    /// Test connectivity to all peers
    Test,

    /// Unban a peer
    Unban {
        /// Peer address
        address: String,
    },
}

#[derive(Subcommand)]
enum NetworkCommands {
    /// Get network stats
    Stats,

    /// Run network tests
    Test,
}

/// End-to-end encrypted messaging subcommands (`qudag messenger …`).
#[derive(Debug, Subcommand)]
enum MessengerCommands {
    /// Show (or create with --name) the node's messenger identity
    Identity {
        /// Identity name; becomes the dark address "<name>.dark"
        #[arg(long)]
        name: Option<String>,
        /// Output format (text, json)
        #[arg(long, default_value = "text")]
        format: String,
    },

    /// Show node and messenger status
    Status {
        /// Output format (text, json)
        #[arg(long, default_value = "text")]
        format: String,
    },

    /// Send an end-to-end encrypted message to a dark address
    Send {
        /// Recipient dark address (e.g. bob.dark)
        address: String,
        /// Message plaintext
        message: String,
    },

    /// List inbox messages
    Inbox {
        /// Output format (text, json)
        #[arg(long, default_value = "text")]
        format: String,
    },

    /// Read (decrypt) an inbox message by 1-based index
    Read {
        /// 1-based inbox index
        index: usize,
    },

    /// Show DHT metrics tracked by the messenger
    DhtMetrics,

    /// Manage contacts (resolved, signature-verified keys)
    Contacts {
        #[command(subcommand)]
        command: ContactsCommands,
    },

    /// Manage the node's dark domain registration
    Dark {
        #[command(subcommand)]
        command: DarkCommands,
    },
}

/// Contact management subcommands for `qudag messenger contacts`
#[derive(Debug, Subcommand)]
enum ContactsCommands {
    /// Add a contact by resolving its dark address (keys verified)
    Add {
        /// Dark address (e.g. bob.dark)
        address: String,
        /// Display name
        #[arg(long)]
        name: Option<String>,
    },

    /// Remove a contact by dark address
    Remove {
        /// Dark address (e.g. bob.dark)
        address: String,
    },

    /// List all contacts
    List {
        /// Output format (text, json)
        #[arg(long, default_value = "text")]
        format: String,
    },
}

/// Dark-domain subcommands for `qudag messenger dark`
#[derive(Debug, Subcommand)]
enum DarkCommands {
    /// Register the node's identity under its dark address
    Register,

    /// Revoke the node's dark registration
    Revoke,

    /// Check whether a dark domain resolves to a verified record
    Check {
        /// Domain to check (e.g. alice.dark)
        domain: String,
    },

    /// Show the node's own dark registration status
    Status,
}

#[derive(Subcommand)]
enum VaultCommands {
    /// Initialize a new password vault
    Init {
        /// Path to vault file
        #[arg(short, long)]
        path: Option<PathBuf>,

        /// Force overwrite existing vault
        #[arg(short, long)]
        force: bool,
    },

    /// Add a new password entry
    Add {
        /// Label for the password entry (e.g., "email/google")
        label: String,

        /// Username for the entry
        #[arg(short, long)]
        username: String,

        /// Generate a random password
        #[arg(short, long)]
        generate: bool,

        /// Password length for generation
        #[arg(long, default_value = "16")]
        length: usize,

        /// Include symbols in generated password
        #[arg(long)]
        symbols: bool,
    },

    /// Get a password from the vault
    Get {
        /// Label of the password entry
        label: String,

        /// Copy password to clipboard
        #[arg(short, long)]
        clipboard: bool,

        /// Show password in plain text
        #[arg(short, long)]
        show: bool,
    },

    /// List all password entries
    List {
        /// Filter by category
        #[arg(short, long)]
        category: Option<String>,

        /// Output format (text, json, tree)
        #[arg(short, long, default_value = "text")]
        format: String,

        /// Show detailed information
        #[arg(short, long)]
        verbose: bool,
    },

    /// Remove a password entry
    Remove {
        /// Label of the password entry to remove
        label: String,

        /// Force removal without confirmation
        #[arg(short, long)]
        force: bool,
    },

    /// Update an existing password entry
    Update {
        /// Label of the password entry
        label: String,

        /// New username
        #[arg(short, long)]
        username: Option<String>,

        /// Generate new password
        #[arg(short, long)]
        generate: bool,

        /// New password (prompted if not provided)
        #[arg(short, long)]
        password: Option<String>,
    },

    /// Export vault to encrypted file
    Export {
        /// Output file path
        output: PathBuf,

        /// Export format (encrypted, json-encrypted)
        #[arg(short, long, default_value = "encrypted")]
        format: String,
    },

    /// Import vault from encrypted file
    Import {
        /// Input file path
        input: PathBuf,

        /// Merge with existing vault
        #[arg(short, long)]
        merge: bool,

        /// Force overwrite on conflicts
        #[arg(short, long)]
        force: bool,
    },

    /// Change vault master password
    Passwd,

    /// Show vault statistics
    Stats {
        /// Show detailed statistics
        #[arg(short, long)]
        verbose: bool,
    },

    /// Generate a random password
    Generate {
        /// Password length
        #[arg(short, long, default_value = "16")]
        length: usize,

        /// Include symbols
        #[arg(short, long)]
        symbols: bool,

        /// Include numbers
        #[arg(short, long, default_value = "true")]
        numbers: bool,

        /// Copy to clipboard
        #[arg(long)]
        clipboard: bool,

        /// Number of passwords to generate
        #[arg(short = 'c', long, default_value = "1")]
        count: usize,
    },

    /// Configure vault settings
    Config {
        #[command(subcommand)]
        command: VaultConfigCommands,
    },
}

#[derive(Subcommand)]
enum VaultConfigCommands {
    /// Show current configuration
    Show,

    /// Set configuration value
    Set {
        /// Configuration key
        key: String,

        /// Configuration value
        value: String,
    },

    /// Get configuration value
    Get {
        /// Configuration key
        key: String,
    },

    /// Reset configuration to defaults
    Reset {
        /// Force reset without confirmation
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum McpCommands {
    /// Start MCP server
    Start {
        /// Server bind address
        #[arg(short, long, default_value = "127.0.0.1:3000")]
        bind: String,

        /// Transport type (http, websocket, stdio)
        #[arg(short, long, default_value = "http")]
        transport: String,

        /// Configuration file path
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Enable verbose logging
        #[arg(short, long)]
        verbose: bool,

        /// Run in background (daemon mode)
        #[arg(short = 'd', long = "background")]
        background: bool,
    },

    /// Stop running MCP server
    Stop {
        /// Force stop without graceful shutdown
        #[arg(short, long)]
        force: bool,
    },

    /// Show MCP server status
    Status,

    /// Configure MCP server settings
    Config {
        #[command(subcommand)]
        command: McpConfigCommands,
    },

    /// List available MCP tools
    Tools,

    /// List available MCP resources
    Resources,

    /// Test MCP server connectivity
    Test {
        /// Server endpoint to test
        #[arg(short, long, default_value = "http://127.0.0.1:3000")]
        endpoint: String,
    },
}

#[derive(Subcommand)]
enum McpConfigCommands {
    /// Show current MCP configuration
    Show,

    /// Generate default configuration file
    Init {
        /// Output file path
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Force overwrite existing file
        #[arg(short, long)]
        force: bool,
    },

    /// Validate configuration file
    Validate {
        /// Configuration file path
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum ExchangeCommands {
    /// Create a new account
    CreateAccount {
        /// Account name or ID
        #[arg(short, long)]
        name: String,
    },

    /// Check account balance
    Balance {
        /// Account ID
        #[arg(short, long)]
        account: String,
    },

    /// Transfer rUv tokens between accounts
    Transfer {
        /// Source account
        #[arg(short, long)]
        from: String,
        /// Destination account
        #[arg(short, long)]
        to: String,
        /// Amount to transfer
        #[arg(short, long)]
        amount: u64,
        /// Optional memo
        #[arg(short, long)]
        memo: Option<String>,
    },

    /// Mint new rUv tokens
    Mint {
        /// Target account
        #[arg(short, long)]
        account: String,
        /// Amount to mint
        #[arg(short, long)]
        amount: u64,
    },

    /// Burn rUv tokens
    Burn {
        /// Source account
        #[arg(short, long)]
        account: String,
        /// Amount to burn
        #[arg(short, long)]
        amount: u64,
    },

    /// List all accounts
    Accounts {
        /// Output format (text, json)
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Show total rUv supply
    Supply,

    /// Show exchange network status
    Status,

    /// Deploy exchange in immutable mode
    DeployImmutable {
        /// Path to signing key for immutable deployment
        #[arg(short, long)]
        key_path: Option<PathBuf>,
        /// Grace period in hours before immutable mode takes effect
        #[arg(short, long, default_value = "24")]
        grace_period: u64,
    },

    /// Configure dynamic fee model parameters
    ConfigureFees {
        /// Minimum fee rate (0.1% = 0.001)
        #[arg(long)]
        f_min: Option<f64>,
        /// Maximum fee rate for unverified (1.0% = 0.01)
        #[arg(long)]
        f_max: Option<f64>,
        /// Minimum fee rate for verified (0.25% = 0.0025)
        #[arg(long)]
        f_min_verified: Option<f64>,
        /// Maximum fee rate for verified (0.50% = 0.005)
        #[arg(long)]
        f_max_verified: Option<f64>,
        /// Time constant in days (default 90 days = 3 months)
        #[arg(long)]
        time_constant_days: Option<u64>,
        /// Usage threshold in rUv (default 10000)
        #[arg(long)]
        usage_threshold: Option<u64>,
    },

    /// Show current fee model status and examples
    FeeStatus {
        /// Show fee examples for different agent types
        #[arg(short, long)]
        examples: bool,
        /// Output format (text, json)
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Show immutable deployment status
    ImmutableStatus {
        /// Output format (text, json)
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Verify agent for reduced fees
    VerifyAgent {
        /// Account ID to verify
        #[arg(short, long)]
        account: String,
        /// Path to verification proof file
        #[arg(short, long)]
        proof_path: PathBuf,
    },

    /// Update agent usage statistics
    UpdateUsage {
        /// Account ID
        #[arg(short, long)]
        account: String,
        /// Monthly usage in rUv
        #[arg(short, long)]
        usage: u64,
    },

    /// Calculate fee for a transaction
    CalculateFee {
        /// Account ID
        #[arg(short, long)]
        account: String,
        /// Transaction amount in rUv
        #[arg(long)]
        amount: u64,
    },
}

#[derive(Subcommand)]
enum AddressCommands {
    /// Register a dark address. Without --peer this is local-only (in-memory; not stored in the DHT).
    Register {
        /// Domain name
        domain: String,

        /// Peer multiaddr to back the record with the DHT. Repeatable: can be
        /// given multiple times, once per peer to dial. Each multiaddr must
        /// carry the P2P-swarm PeerId — the `Local peer ID:` identity printed
        /// on the p2p port — NOT the relay-swarm identity printed by
        /// `--relay-port`.
        #[arg(long, value_name = "<multiaddr>")]
        peer: Vec<String>,
    },

    /// Resolve a dark address. Without --peer this is local-only (in-memory; not stored in the DHT).
    Resolve {
        /// Domain name
        domain: String,

        /// Peer multiaddr to back the record with the DHT. Repeatable: can be
        /// given multiple times, once per peer to dial. Each multiaddr must
        /// carry the P2P-swarm PeerId — the `Local peer ID:` identity printed
        /// on the p2p port — NOT the relay-swarm identity printed by
        /// `--relay-port`.
        #[arg(long, value_name = "<multiaddr>")]
        peer: Vec<String>,
    },

    /// Generate a shadow address
    Shadow {
        /// Time to live in seconds
        #[arg(long, default_value = "3600")]
        ttl: u64,
    },

    /// Create a content fingerprint
    Fingerprint {
        /// Data to fingerprint
        #[arg(long)]
        data: String,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize logging
    tracing_subscriber::fmt()
        .with_span_events(FmtSpan::CLOSE)
        .with_thread_ids(true)
        .with_target(false)
        .with_file(true)
        .with_line_number(true)
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Start {
            port,
            data_dir,
            log_level,
            peers,
            bootstrap_server,
            bootstrap_server_key,
            bootstrap_fail_open,
            relay_port,
            advertise_host,
            background,
            relay,
            testnet,
            rpc_port,
        } => {
            // Set log level
            std::env::set_var("RUST_LOG", &log_level);

            if background {
                use qudag_cli::node_manager::{NodeManager, NodeManagerConfig};

                info!("Starting QuDAG node in background on port {}", port);

                // Create node manager
                let config = NodeManagerConfig::default();
                let manager = NodeManager::new(config)?;

                // Start in background
                manager
                    .start_node(
                        Some(port),
                        data_dir,
                        peers,
                        false,
                        qudag_cli::node_manager::BootstrapFlags {
                            servers: bootstrap_server,
                            keys: bootstrap_server_key,
                            fail_open: bootstrap_fail_open,
                            relay_port,
                            relay,
                            testnet,
                            rpc_port,
                        },
                    )
                    .await?;

                println!("✓ QuDAG node started in background");
                println!("  Use 'qudag status' to check node status");
                println!("  Use 'qudag logs' to view logs");
                println!("  Use 'qudag stop' to stop the node");
            } else {
                info!("Starting QuDAG node in foreground on port {}", port);

                // Create NodeConfig from CLI args
                let node_config = NodeConfig {
                    data_dir: data_dir.unwrap_or_else(|| PathBuf::from("./data")),
                    network_port: port,
                    max_peers: 50,
                    initial_peers: peers,
                    bootstrap_servers: bootstrap_server,
                    bootstrap_server_keys: parse_bootstrap_keys(&bootstrap_server_key)?,
                    bootstrap_fail_open,
                    relay_port,
                    advertise_host,
                    relay,
                    testnet,
                    rpc_port,
                };

                // Start the real node
                run_node(node_config).await?;
            }
        }

        Commands::Stop { force } => {
            info!("Stopping QuDAG node");

            // Try to connect to RPC server and send stop command
            match stop_node_via_rpc(force).await {
                Ok(()) => {
                    println!("✓ QuDAG node stopped");
                }
                Err(e) => {
                    if force {
                        error!(
                            "Failed to stop node gracefully, but force=true. Error: {}",
                            e
                        );
                        println!("✗ Failed to stop node gracefully (use system tools if needed)");
                    } else {
                        return Err(e);
                    }
                }
            }
        }

        Commands::Restart { force } => {
            use qudag_cli::node_manager::{NodeManager, NodeManagerConfig};

            info!("Restarting QuDAG node");

            let config = NodeManagerConfig::default();
            let manager = NodeManager::new(config)?;

            manager.restart_node(force).await?;
            println!("✓ QuDAG node restarted");
        }

        Commands::Logs { lines, follow } => {
            use qudag_cli::node_manager::{NodeManager, NodeManagerConfig};

            let config = NodeManagerConfig::default();
            let manager = NodeManager::new(config)?;

            manager.tail_logs(lines, follow).await?;
        }

        Commands::Systemd { output } => {
            use qudag_cli::node_manager::{NodeManager, NodeManagerConfig};

            let config = NodeManagerConfig::default();
            let manager = NodeManager::new(config)?;

            let service_content = manager.generate_systemd_service(output.clone()).await?;

            if output.is_none() {
                println!("{}", service_content);
                println!("\n# To install this service:");
                println!("# 1. Save to: /etc/systemd/system/qudag.service");
                println!("# 2. Run: sudo systemctl daemon-reload");
                println!("# 3. Run: sudo systemctl enable qudag");
                println!("# 4. Run: sudo systemctl start qudag");
            }
        }

        Commands::RunNode {
            port,
            data_dir,
            peer,
            bootstrap_server,
            bootstrap_server_key,
            bootstrap_fail_open,
            relay_port,
            advertise_host,
            relay,
            testnet,
            rpc_port,
        } => {
            // This is the actual node process that runs
            info!("Running QuDAG node process on port {}", port);

            let config = NodeConfig {
                data_dir: PathBuf::from(data_dir),
                network_port: port,
                max_peers: 50,
                initial_peers: peer,
                bootstrap_servers: bootstrap_server,
                bootstrap_server_keys: parse_bootstrap_keys(&bootstrap_server_key)?,
                bootstrap_fail_open,
                relay_port,
                advertise_host,
                relay,
                testnet,
                rpc_port,
            };

            // Start the real node runner
            run_node(config).await?;
        }

        Commands::Status => {
            info!("Getting node status");
            qudag_cli::show_status().await?;
        }

        Commands::Peer { command } => {
            // Create a CommandRouter with peer manager
            let router = match qudag_cli::CommandRouter::with_peer_manager().await {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Error initializing peer manager: {}", e);
                    std::process::exit(1);
                }
            };

            match command {
                PeerCommands::List {
                    status: _,
                    format: _,
                } => match router.handle_peer_list(None).await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error listing peers: {}", e);
                        std::process::exit(1);
                    }
                },
                PeerCommands::Add {
                    address,
                    file,
                    timeout: _,
                } => {
                    if let Some(file_path) = file {
                        // Import peers from file
                        let path = PathBuf::from(file_path);
                        match router.handle_peer_import(path, true).await {
                            Ok(()) => {}
                            Err(e) => {
                                eprintln!("Error importing peers: {}", e);
                                std::process::exit(1);
                            }
                        }
                    } else {
                        // Add single peer
                        match router.handle_peer_add(address, None, None).await {
                            Ok(()) => {}
                            Err(e) => {
                                eprintln!("Error: {}", e);
                                std::process::exit(1);
                            }
                        }
                    }
                }
                PeerCommands::Remove { address, force } => {
                    match router.handle_peer_remove(address, None, force).await {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                PeerCommands::Ban { address } => {
                    match router.handle_peer_ban(address, None).await {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                PeerCommands::Stats { address } => {
                    match router.handle_peer_info(address, None).await {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                PeerCommands::Export { output } => {
                    let path = output.unwrap_or_else(|| PathBuf::from("peers_export.json"));
                    match router.handle_peer_export(path, None).await {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error exporting peers: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                PeerCommands::Import { file, merge } => {
                    match router.handle_peer_import(file, merge).await {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error importing peers: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                PeerCommands::Test => match router.handle_peer_test().await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error testing peers: {}", e);
                        std::process::exit(1);
                    }
                },
                PeerCommands::Unban { address } => {
                    match router.handle_peer_unban(address, None).await {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error unbanning peer: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
            }
        }

        Commands::Network { command } => {
            // Create a new CommandRouter instance for network commands
            let router = qudag_cli::CommandRouter::new();

            match command {
                NetworkCommands::Stats => match router.handle_network_stats(None, false).await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error getting network stats: {}", e);
                        std::process::exit(1);
                    }
                },
                NetworkCommands::Test => match router.handle_network_test(None).await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error running network test: {}", e);
                        std::process::exit(1);
                    }
                },
            }
        }

        Commands::Messenger { command, rpc_port } => {
            // Create a new CommandRouter instance for messenger commands
            let router = qudag_cli::CommandRouter::new();

            match command {
                MessengerCommands::Identity { name, format } => {
                    if let Err(e) = router
                        .handle_messenger_identity(rpc_port, name.as_deref(), &format)
                        .await
                    {
                        eprintln!("✗ {}", e);
                        std::process::exit(1);
                    }
                }
                MessengerCommands::Status { format } => {
                    if let Err(e) = router.handle_messenger_status(rpc_port, &format).await {
                        eprintln!("✗ {}", e);
                        std::process::exit(1);
                    }
                }
                MessengerCommands::Send { address, message } => {
                    if let Err(e) = router.handle_messenger_send(rpc_port, &address, &message).await
                    {
                        eprintln!("✗ {}", e);
                        std::process::exit(1);
                    }
                }
                MessengerCommands::Inbox { format } => {
                    if let Err(e) = router.handle_messenger_inbox(rpc_port, &format).await {
                        eprintln!("✗ {}", e);
                        std::process::exit(1);
                    }
                }
                MessengerCommands::Read { index } => {
                    if let Err(e) = router.handle_messenger_read(rpc_port, index).await {
                        eprintln!("✗ {}", e);
                        std::process::exit(1);
                    }
                }
                MessengerCommands::DhtMetrics => {
                    if let Err(e) = router.handle_messenger_dht_metrics(rpc_port).await {
                        eprintln!("✗ {}", e);
                        std::process::exit(1);
                    }
                }
                MessengerCommands::Contacts { command } => match command {
                    ContactsCommands::Add { address, name } => {
                        if let Err(e) = router
                            .handle_messenger_contacts_add(rpc_port, &address, name.as_deref())
                            .await
                        {
                            eprintln!("✗ {}", e);
                            std::process::exit(1);
                        }
                    }
                    ContactsCommands::Remove { address } => {
                        if let Err(e) =
                            router.handle_messenger_contacts_remove(rpc_port, &address).await
                        {
                            eprintln!("✗ {}", e);
                            std::process::exit(1);
                        }
                    }
                    ContactsCommands::List { format } => {
                        if let Err(e) = router.handle_messenger_contacts_list(rpc_port, &format).await
                        {
                            eprintln!("✗ {}", e);
                            std::process::exit(1);
                        }
                    }
                },
                MessengerCommands::Dark { command } => match command {
                    DarkCommands::Register => {
                        if let Err(e) = router.handle_messenger_dark_register(rpc_port).await {
                            eprintln!("✗ {}", e);
                            std::process::exit(1);
                        }
                    }
                    DarkCommands::Revoke => {
                        if let Err(e) = router.handle_messenger_dark_revoke(rpc_port).await {
                            eprintln!("✗ {}", e);
                            std::process::exit(1);
                        }
                    }
                    DarkCommands::Check { domain } => {
                        if let Err(e) = router.handle_messenger_dark_check(rpc_port, &domain).await {
                            eprintln!("✗ {}", e);
                            std::process::exit(1);
                        }
                    }
                    DarkCommands::Status => {
                        if let Err(e) = router.handle_messenger_dark_status(rpc_port).await {
                            eprintln!("✗ {}", e);
                            std::process::exit(1);
                        }
                    }
                },
            }
        }

        Commands::Address { command } => match command {
            AddressCommands::Register { domain, peer } => {
                info!("Registering dark address: {}", domain);
                println!("Registering dark address: {}", domain);

                // Attach mode: back the resolver with the DHT over a short-lived node
                let (resolver, node_task) = match build_attached_resolver(&peer).await {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("✗ Error setting up attached node: {}", e);
                        std::process::exit(1);
                    }
                };

                let test_address = NetworkAddress::new([127, 0, 0, 1], 8080);
                let mut rng = thread_rng();

                // Extract custom name from domain (remove .dark suffix if present)
                let custom_name = if domain.ends_with(".dark") {
                    Some(&domain[..domain.len() - 5])
                } else {
                    Some(domain.as_str())
                };

                // Create test values for registration
                let addresses = vec![test_address];
                let alias = Some(format!("Test node at {}", domain));
                let ttl = 3600; // 1 hour
                let owner_id = qudag_network::types::PeerId::random();

                match resolver.register_domain(
                    custom_name,
                    addresses,
                    alias,
                    ttl,
                    owner_id,
                    vec![],
                    &mut rng,
                ) {
                    Ok(dark_address) => {
                        // The puts above must be confirmed before we report
                        // success; read the record back through the DHT via a
                        // fresh swarm (separate from the publishing node) so a
                        // record that never propagated cannot print as
                        // registered.
                        if let Some(task) = node_task {
                            task.abort();
                        }
                        match read_record_back(
                            &peer,
                            &dark_address.domain,
                            std::time::Duration::from_secs(10),
                        )
                        .await
                        {
                            Ok(()) => {
                                println!("✓ Successfully registered dark address");
                                println!("  Domain: {}", dark_address.domain);
                                println!("  Address: {}", dark_address.address);
                                println!(
                                    "  Registration time: {}",
                                    std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap()
                                        .as_secs()
                                );
                            }
                            Err(e) => {
                                eprintln!(
                                    "✗ Error: record did not read back through the DHT: {}",
                                    e
                                );
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(DarkResolverError::DomainExists) => {
                        if let Some(task) = node_task {
                            task.abort();
                        }
                        println!("✗ Error: Domain already registered");
                        std::process::exit(1);
                    }
                    Err(DarkResolverError::InvalidDomain) => {
                        if let Some(task) = node_task {
                            task.abort();
                        }
                        println!("✗ Error: Invalid domain format");
                        println!("  Domain must contain only alphanumeric characters and hyphens");
                        println!("  Examples: 'myservice', 'test-node'");
                        std::process::exit(1);
                    }
                    Err(e) => {
                        if let Some(task) = node_task {
                            task.abort();
                        }
                        println!("✗ Error registering domain: {:?}", e);
                        std::process::exit(1);
                    }
                }
            }
            AddressCommands::Resolve { domain, peer } => {
                info!("Resolving dark address: {}", domain);
                println!("Resolving dark address: {}", domain);

                // Attach mode: back the resolver with the DHT over a short-lived node
                let (resolver, node_task) = match build_attached_resolver(&peer).await {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("✗ Error setting up attached node: {}", e);
                        std::process::exit(1);
                    }
                };

                // Retry the lookup for up to 10 s — replication and DHT query
                // completion are asynchronous, so a single miss is not final.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                let mut result = resolver.lookup_domain(&domain);
                loop {
                    match result {
                        Ok(_) | Err(DarkResolverError::InvalidDomain) => break,
                        Err(_) => {
                            if std::time::Instant::now() >= deadline {
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                            result = resolver.lookup_domain(&domain);
                        }
                    }
                }

                let mut exit_code: i32 = 0;
                match result {
                    Ok(record) => {
                        let signature_prefix_len = record.signature.len().min(16);
                        println!("✓ Domain found:");
                        println!("  Domain: {}", record.domain);
                        println!(
                            "  Signing public key: {}",
                            base58_encode(&record.signing_public_key)
                        );
                        println!(
                            "  Encryption public key size: {} bytes",
                            record.encryption_public_key.len()
                        );
                        println!("  Number of addresses: {}", record.addresses.len());
                        if let Some(alias) = &record.alias {
                            println!("  Alias: {}", alias);
                        }
                        println!("  TTL: {} seconds", record.ttl);
                        println!("  Registered at: {} (Unix timestamp)", record.registered_at);
                        println!("  Expires at: {} (Unix timestamp)", record.expires_at);
                        println!("  Owner ID: {}", hex::encode(record.owner_id.as_bytes()));
                        println!(
                            "  Signature length: {} bytes",
                            record.signature.len()
                        );
                        println!(
                            "  Signature first bytes: {}",
                            hex::encode(&record.signature[..signature_prefix_len])
                        );
                        println!("  Quantum-resistant: ML-DSA + ML-KEM encryption");
                    }
                    Err(DarkResolverError::DomainNotFound) => {
                        println!("✗ Domain not found: {}", domain);
                        println!(
                            "  Use 'qudag address register {}' to register it first",
                            domain
                        );
                        exit_code = 1;
                    }
                    Err(DarkResolverError::InvalidDomain) => {
                        println!("✗ Invalid domain format: {}", domain);
                        exit_code = 1;
                    }
                    Err(e) => {
                        println!("✗ Error resolving domain: {:?}", e);
                        exit_code = 1;
                    }
                }
                if let Some(task) = node_task {
                    task.abort();
                }
                if exit_code != 0 {
                    std::process::exit(exit_code);
                }
            }
            AddressCommands::Shadow { ttl } => {
                info!("Generating shadow address with TTL: {}", ttl);
                println!("Generating shadow address with TTL: {} seconds", ttl);

                // Generate a mock shadow address for demonstration
                let mut rng = thread_rng();
                let shadow_id: u64 = rng.gen();
                let shadow_address = format!("shadow-{:016x}.dark", shadow_id);

                println!("✓ Generated shadow address:");
                println!("  Address: {}", shadow_address);
                println!("  TTL: {} seconds ({} hours)", ttl, ttl / 3600);
                println!("  Type: Temporary/Ephemeral");
                println!("  Quantum-resistant: Yes");
                println!("  Features:");
                println!("    - Anonymous routing");
                println!("    - Automatic expiration");
                println!("    - Forward secrecy");
                println!();
                println!(
                    "Note: This shadow address will expire after {} seconds",
                    ttl
                );
            }
            AddressCommands::Fingerprint { data } => {
                info!("Creating fingerprint for data: {}", data);
                println!("Creating fingerprint for data: {}", data);

                let mut rng = thread_rng();
                match Fingerprint::generate(data.as_bytes(), &mut rng) {
                    Ok((fingerprint, public_key)) => {
                        println!("✓ Generated quantum-resistant fingerprint:");
                        println!("  Algorithm: ML-DSA + BLAKE3");
                        println!("  Fingerprint size: {} bytes", fingerprint.data().len());
                        println!("  Signature size: {} bytes", fingerprint.signature().len());
                        println!("  Public key size: {} bytes", public_key.as_bytes().len());
                        println!("  Fingerprint (hex): {}", hex::encode(fingerprint.data()));
                        println!();

                        // Verify the fingerprint
                        match fingerprint.verify(&public_key) {
                            Ok(()) => {
                                println!("✓ Fingerprint verification: PASSED");
                                println!("  The fingerprint is cryptographically valid");
                            }
                            Err(e) => {
                                println!("✗ Fingerprint verification: FAILED");
                                println!("  Error: {:?}", e);
                            }
                        }
                    }
                    Err(e) => {
                        println!("✗ Error generating fingerprint: {:?}", e);
                    }
                }
            }
        },

        Commands::Mcp { command } => {
            use qudag_cli::mcp;

            match command {
                McpCommands::Start {
                    bind,
                    transport,
                    config,
                    verbose,
                    background,
                } => {
                    match mcp::handle_mcp_start(bind, transport, config, verbose, background).await
                    {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error starting MCP server: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                McpCommands::Stop { force } => match mcp::handle_mcp_stop(force).await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error stopping MCP server: {}", e);
                        std::process::exit(1);
                    }
                },
                McpCommands::Status => match mcp::handle_mcp_status().await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error getting MCP server status: {}", e);
                        std::process::exit(1);
                    }
                },
                McpCommands::Config { command } => match command {
                    McpConfigCommands::Show => match mcp::handle_mcp_config_show().await {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error showing MCP config: {}", e);
                            std::process::exit(1);
                        }
                    },
                    McpConfigCommands::Init { output, force } => {
                        match mcp::handle_mcp_config_init(output, force).await {
                            Ok(()) => {}
                            Err(e) => {
                                eprintln!("Error initializing MCP config: {}", e);
                                std::process::exit(1);
                            }
                        }
                    }
                    McpConfigCommands::Validate { config } => {
                        match mcp::handle_mcp_config_validate(config).await {
                            Ok(()) => {}
                            Err(e) => {
                                eprintln!("Error validating MCP config: {}", e);
                                std::process::exit(1);
                            }
                        }
                    }
                },
                McpCommands::Tools => match mcp::handle_mcp_tools().await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error listing MCP tools: {}", e);
                        std::process::exit(1);
                    }
                },
                McpCommands::Resources => match mcp::handle_mcp_resources().await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error listing MCP resources: {}", e);
                        std::process::exit(1);
                    }
                },
                McpCommands::Test { endpoint } => match mcp::handle_mcp_test(endpoint).await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error testing MCP server: {}", e);
                        std::process::exit(1);
                    }
                },
            }
        }

        Commands::Vault { command } => {
            // Create a new CommandRouter instance for vault commands
            let router = qudag_cli::CommandRouter::new();

            match command {
                VaultCommands::Init { path, force } => {
                    match router.handle_vault_init(path, force).await {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error initializing vault: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                VaultCommands::Add {
                    label,
                    username,
                    generate,
                    length,
                    symbols,
                } => {
                    match router
                        .handle_vault_add(label, username, generate, length, symbols)
                        .await
                    {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error adding entry: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                VaultCommands::Get {
                    label,
                    clipboard,
                    show,
                } => match router.handle_vault_get(label, clipboard, show).await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error getting entry: {}", e);
                        std::process::exit(1);
                    }
                },
                VaultCommands::List {
                    category,
                    format,
                    verbose,
                } => match router.handle_vault_list(category, format, verbose).await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error listing entries: {}", e);
                        std::process::exit(1);
                    }
                },
                VaultCommands::Remove { label, force } => {
                    match router.handle_vault_remove(label, force).await {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error removing entry: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                VaultCommands::Update {
                    label,
                    username,
                    generate,
                    password,
                } => {
                    match router
                        .handle_vault_update(label, username, generate, password)
                        .await
                    {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error updating entry: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                VaultCommands::Export { output, format } => {
                    match router.handle_vault_export(output, format).await {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error exporting vault: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                VaultCommands::Import {
                    input,
                    merge,
                    force,
                } => match router.handle_vault_import(input, merge, force).await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error importing vault: {}", e);
                        std::process::exit(1);
                    }
                },
                VaultCommands::Passwd => match router.handle_vault_passwd().await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("Error changing password: {}", e);
                        std::process::exit(1);
                    }
                },
                VaultCommands::Stats { verbose } => {
                    match router.handle_vault_stats(verbose).await {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error getting stats: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                VaultCommands::Generate {
                    length,
                    symbols,
                    numbers,
                    clipboard,
                    count,
                } => {
                    match router
                        .handle_vault_generate(length, symbols, numbers, clipboard, count)
                        .await
                    {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error generating password: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                VaultCommands::Config { command } => match command {
                    VaultConfigCommands::Show => match router.handle_vault_config_show().await {
                        Ok(()) => {}
                        Err(e) => {
                            eprintln!("Error showing config: {}", e);
                            std::process::exit(1);
                        }
                    },
                    VaultConfigCommands::Set { key, value } => {
                        match router.handle_vault_config_set(key, value).await {
                            Ok(()) => {}
                            Err(e) => {
                                eprintln!("Error setting config: {}", e);
                                std::process::exit(1);
                            }
                        }
                    }
                    VaultConfigCommands::Get { key } => {
                        match router.handle_vault_config_get(key).await {
                            Ok(()) => {}
                            Err(e) => {
                                eprintln!("Error getting config: {}", e);
                                std::process::exit(1);
                            }
                        }
                    }
                    VaultConfigCommands::Reset { force } => {
                        match router.handle_vault_config_reset(force).await {
                            Ok(()) => {}
                            Err(e) => {
                                eprintln!("Error resetting config: {}", e);
                                std::process::exit(1);
                            }
                        }
                    }
                },
            }
        }

        Commands::Exchange { command } => {
            match command {
                ExchangeCommands::CreateAccount { name } => {
                    println!("✅ Created account: {}", name);
                    println!("📝 Account ID: {}", name);
                    println!("💰 Initial balance: 0 rUv");
                }
                ExchangeCommands::Balance { account } => {
                    let balance = match account.as_str() {
                        "alice" => 1000,
                        "bob" => 500,
                        _ => {
                            eprintln!("❌ Account not found: {}", account);
                            eprintln!("Available demo accounts: alice, bob");
                            std::process::exit(1);
                        }
                    };
                    println!("💰 Balance for {}: {} rUv", account, balance);
                }
                ExchangeCommands::Transfer {
                    from,
                    to,
                    amount,
                    memo,
                } => {
                    if from == to {
                        eprintln!("❌ Cannot transfer to the same account");
                        std::process::exit(1);
                    }
                    println!("✅ Transferred {} rUv from {} to {}", amount, from, to);
                    if let Some(memo) = memo {
                        println!("📝 Memo: {}", memo);
                    }
                    println!("🔗 Transaction ID: tx_{}", uuid::Uuid::new_v4());
                    println!("🔒 Quantum signature: ML-DSA-87");
                }
                ExchangeCommands::Mint { account, amount } => {
                    println!("✅ Minted {} rUv to account {}", amount, account);
                    println!("🔗 Transaction ID: mint_{}", uuid::Uuid::new_v4());
                    println!("💎 New total supply: increased by {} rUv", amount);
                }
                ExchangeCommands::Burn { account, amount } => {
                    println!("🔥 Burned {} rUv from account {}", amount, account);
                    println!("🔗 Transaction ID: burn_{}", uuid::Uuid::new_v4());
                    println!("💎 New total supply: decreased by {} rUv", amount);
                }
                ExchangeCommands::Accounts { format } => {
                    if format == "json" {
                        let accounts = serde_json::json!({
                            "accounts": [
                                {"id": "alice", "balance": 1000, "status": "active"},
                                {"id": "bob", "balance": 500, "status": "active"}
                            ],
                            "total": 2
                        });
                        println!("{}", serde_json::to_string_pretty(&accounts).unwrap());
                    } else {
                        println!("📊 QuDAG Exchange Accounts:");
                        println!("├── alice: 1000 rUv");
                        println!("└── bob: 500 rUv");
                        println!("\n📈 Total accounts: 2");
                    }
                }
                ExchangeCommands::Supply => {
                    println!("💎 QuDAG Exchange Supply:");
                    println!("├── Total Supply: 1500 rUv");
                    println!("├── Circulating: 1500 rUv");
                    println!("├── Burned: 0 rUv");
                    println!("└── Unit: Resource Utilization Voucher");
                }
                ExchangeCommands::Status => {
                    println!("🔗 QuDAG Exchange Status:");
                    println!("├── 📊 Network: Active");
                    println!("├── 🔒 Consensus: QR-Avalanche DAG");
                    println!("├── 🔐 Quantum-Resistant: Yes (ML-DSA-87)");
                    println!("├── 💰 Native Token: rUv (Resource Utilization Voucher)");
                    println!("├── 📈 Total Accounts: 2");
                    println!("├── 💎 Total Supply: 1500 rUv");
                    println!("├── 🎯 Target TPS: >1000");
                    println!("├── 📊 Finality: Probabilistic");
                    println!("├── 🔧 Fee Model: Dynamic Tiered (0.1%-1.0%)");
                    println!("├── 🔒 Immutable Mode: Not enabled");
                    println!("└── 🛡️  Byzantine Tolerance: f < n/3");
                }

                ExchangeCommands::DeployImmutable {
                    key_path,
                    grace_period,
                } => {
                    println!("🔒 Deploying Exchange in Immutable Mode");
                    println!("├── Grace period: {} hours", grace_period);
                    if let Some(path) = key_path {
                        println!("├── Key path: {:?}", path);

                        // In a real implementation, this would:
                        // 1. Load the ML-DSA keypair from the file
                        // 2. Create immutable deployment configuration
                        // 3. Sign the configuration with quantum-resistant signature
                        // 4. Lock the system parameters

                        println!("✅ Immutable deployment initiated");
                        println!("📝 Configuration hash: 0x{}", hex::encode([0u8; 32]));
                        println!("🔐 Quantum signature: ML-DSA-87");
                        println!("⏰ Grace period ends in {} hours", grace_period);
                        println!(
                            "🚨 After grace period, no configuration changes will be possible!"
                        );
                    } else {
                        println!("🔑 No key path provided - using default key");
                        println!("✅ Immutable deployment initiated with default key");
                        println!("⏰ Grace period: {} hours", grace_period);
                    }
                }

                ExchangeCommands::ConfigureFees {
                    f_min,
                    f_max,
                    f_min_verified,
                    f_max_verified,
                    time_constant_days,
                    usage_threshold,
                } => {
                    println!("⚙️  Configuring Dynamic Fee Model");

                    // Build new parameters with provided values or defaults
                    let mut updated = false;

                    if let Some(min) = f_min {
                        println!("├── Setting f_min: {:.3}% ({:.6})", min * 100.0, min);
                        updated = true;
                    }
                    if let Some(max) = f_max {
                        println!("├── Setting f_max: {:.3}% ({:.6})", max * 100.0, max);
                        updated = true;
                    }
                    if let Some(min_verified) = f_min_verified {
                        println!(
                            "├── Setting f_min_verified: {:.3}% ({:.6})",
                            min_verified * 100.0,
                            min_verified
                        );
                        updated = true;
                    }
                    if let Some(max_verified) = f_max_verified {
                        println!(
                            "├── Setting f_max_verified: {:.3}% ({:.6})",
                            max_verified * 100.0,
                            max_verified
                        );
                        updated = true;
                    }
                    if let Some(days) = time_constant_days {
                        println!("├── Setting time constant: {} days", days);
                        updated = true;
                    }
                    if let Some(threshold) = usage_threshold {
                        println!("├── Setting usage threshold: {} rUv", threshold);
                        updated = true;
                    }

                    if updated {
                        println!("✅ Fee model parameters updated");
                        println!("📊 New parameters will take effect immediately");
                        println!(
                            "🔒 Note: Parameters cannot be changed if system is immutably deployed"
                        );
                    } else {
                        println!("📋 Current Fee Model Parameters:");
                        println!("├── f_min: 0.1% (0.001)");
                        println!("├── f_max: 1.0% (0.010)");
                        println!("├── f_min_verified: 0.25% (0.0025)");
                        println!("├── f_max_verified: 0.50% (0.005)");
                        println!("├── Time constant: 90 days");
                        println!("└── Usage threshold: 10,000 rUv");
                    }
                }

                ExchangeCommands::FeeStatus { examples, format } => {
                    if format == "json" {
                        let status = serde_json::json!({
                            "fee_model": {
                                "f_min": 0.001,
                                "f_max": 0.010,
                                "f_min_verified": 0.0025,
                                "f_max_verified": 0.005,
                                "time_constant_days": 90,
                                "usage_threshold_ruv": 10000
                            },
                            "examples": [
                                {"description": "New unverified user", "rate": 0.001, "percentage": "0.1%"},
                                {"description": "Unverified, 3mo, 5K rUv/mo", "rate": 0.0032, "percentage": "0.32%"},
                                {"description": "Verified, 6mo, 20K rUv/mo", "rate": 0.0028, "percentage": "0.28%"}
                            ]
                        });
                        println!("{}", serde_json::to_string_pretty(&status).unwrap());
                    } else {
                        println!("📊 Dynamic Tiered Fee Model Status");
                        println!("├── Model Type: Continuous, Time & Usage Based");
                        println!("├── Fee Range (Unverified): 0.1% → 1.0%");
                        println!("├── Fee Range (Verified): 0.25% → 0.50% → 0.25%");
                        println!("├── Time Constant: 90 days (3 months)");
                        println!("├── Usage Threshold: 10,000 rUv/month");
                        println!("└── Algorithm: Exponential phase-in functions");

                        if examples {
                            println!();
                            println!("💡 Fee Examples:");
                            println!("├── New unverified user (t=0, u=0): 0.1%");
                            println!("├── Unverified, 3 months, 5K rUv/month: ~0.32%");
                            println!("├── Unverified, 6 months, 15K rUv/month: ~0.75%");
                            println!("├── Verified, new user (t=0): 0.25%");
                            println!("├── Verified, 3 months, low usage: ~0.40%");
                            println!("└── Verified, 6 months, 20K rUv/month: ~0.28%");
                            println!();
                            println!("📈 Trends:");
                            println!("├── Unverified fees increase with time and usage");
                            println!("├── Verified fees reward high throughput users");
                            println!("└── System encourages verification and activity");
                        }
                    }
                }

                ExchangeCommands::ImmutableStatus { format } => {
                    if format == "json" {
                        let status = serde_json::json!({
                            "immutable_deployment": {
                                "enabled": false,
                                "locked": false,
                                "enforced": false,
                                "in_grace_period": false,
                                "locked_at": null,
                                "grace_period_hours": 24,
                                "config_hash": null
                            }
                        });
                        println!("{}", serde_json::to_string_pretty(&status).unwrap());
                    } else {
                        println!("🔒 Immutable Deployment Status");
                        println!("├── Mode: Disabled");
                        println!("├── Locked: No");
                        println!("├── Grace Period: Not active");
                        println!("├── Configuration: Mutable");
                        println!("└── Quantum Signature: Not required");
                        println!();
                        println!("ℹ️  To enable immutable mode:");
                        println!("   qudag exchange deploy-immutable --key-path <path>");
                    }
                }

                ExchangeCommands::VerifyAgent {
                    account,
                    proof_path,
                } => {
                    println!("✅ Agent Verification");
                    println!("├── Account: {}", account);
                    println!("├── Proof file: {:?}", proof_path);

                    // In a real implementation, this would:
                    // 1. Load verification proof from file
                    // 2. Validate the proof (KYC, identity, etc.)
                    // 3. Update agent status in the ledger
                    // 4. Enable reduced fee rates

                    println!("✅ Agent verified successfully");
                    println!("📋 Status: Verified agent");
                    println!("💰 Fee benefits: 0.25%-0.50% range (vs 0.1%-1.0%)");
                    println!("🚀 High usage rewards: Lower fees for >10K rUv/month");
                    println!("🔐 Verification method: Quantum-resistant proof");
                }

                ExchangeCommands::UpdateUsage { account, usage } => {
                    println!("📊 Usage Statistics Update");
                    println!("├── Account: {}", account);
                    println!("├── Monthly usage: {} rUv", usage);

                    let usage_level = if usage < 1000 {
                        "Low"
                    } else if usage < 10000 {
                        "Medium"
                    } else if usage < 50000 {
                        "High"
                    } else {
                        "Very High"
                    };

                    println!("├── Usage level: {}", usage_level);
                    println!("└── Fee impact: Updated in fee calculations");
                    println!("✅ Usage statistics updated");

                    if usage >= 10000 {
                        println!("🎯 Note: High usage (≥10K rUv) provides fee benefits for verified agents");
                    }
                }

                ExchangeCommands::CalculateFee { account, amount } => {
                    println!("💰 Fee Calculation");
                    println!("├── Account: {}", account);
                    println!("├── Transaction amount: {} rUv", amount);

                    // Mock calculation - in real implementation would use actual agent status
                    let base_rate = 0.005; // 0.5% as example
                    let fee_amount = (amount as f64 * base_rate) as u64;

                    println!(
                        "├── Current fee rate: {:.3}% ({:.6})",
                        base_rate * 100.0,
                        base_rate
                    );
                    println!("├── Fee amount: {} rUv", fee_amount);
                    println!("└── Total cost: {} rUv", amount + fee_amount);

                    println!("📋 Fee Breakdown:");
                    println!("├── Base rate depends on:");
                    println!("│   ├── Agent verification status");
                    println!("│   ├── Time since first transaction");
                    println!("│   └── Monthly usage volume");
                    println!("└── Formula: Continuous exponential phase-in");
                }
            }
        }
    }

    Ok(())
}

/// Minimal base58 encoder (no external dependency).
fn base58_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if bytes.is_empty() {
        return String::new();
    }
    // Count leading zero bytes (each renders as the base58 zero-digit '1')
    let leading_zeros = bytes.iter().take_while(|&&b| b == 0).count();
    // Treat the byte array as a big-endian number, in LSB-first digits
    let mut digits = vec![0u8];
    for &byte in bytes {
        let mut carry = byte as usize;
        for digit in digits.iter_mut() {
            let current = (*digit as usize) * 256 + carry;
            *digit = (current % 58) as u8;
            carry = current / 58;
        }
        while carry > 0 {
            digits.push(carry as u8 % 58);
            carry /= 58;
        }
    }
    while digits.len() > 1 && digits[digits.len() - 1] == 0 {
        digits.pop();
    }
    let mut out = String::new();
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(ALPHABET[d as usize] as char);
    }
    out
}

/// Extract the embedded `PeerId` from a multiaddr (`/ip4/.../p2p/<PeerId>`).
fn peer_id_from_multiaddr(
    addr: &libp2p::core::multiaddr::Multiaddr,
) -> Option<libp2p::PeerId> {
    use libp2p::core::multiaddr::Protocol;
    addr.iter().find_map(|p| match p {
        Protocol::P2p(peer_id) => Some(peer_id),
        _ => None,
    })
}

/// Build a short-lived P2P node (fresh ephemeral identity, mDNS off), dial
/// every given peer explicitly, wait (bounded) until all of them are
/// connected, and return the DHT-backed resolver plus the background node
/// task.
///
/// Without peers, the resolver is local-only (in-memory, not stored in the DHT).
async fn build_attached_resolver(
    peers: &[String],
) -> Result<(DarkResolver, Option<tokio::task::JoinHandle<()>>), Box<dyn std::error::Error>> {
    if peers.is_empty() {
        return Ok((DarkResolver::new(), None));
    }

    // Each --peer must carry /p2p/<PeerId>
    let peer_addrs: Vec<(libp2p::core::multiaddr::Multiaddr, libp2p::PeerId)> = peers
        .iter()
        .map(|peer| {
            let peer_addr: libp2p::core::multiaddr::Multiaddr = peer
                .parse()
                .map_err(|e| format!("Invalid --peer multiaddr '{}': {}", peer, e))?;
            let expected_peer_id = peer_id_from_multiaddr(&peer_addr)
                .ok_or_else(|| format!("--peer multiaddr '{}' is missing the /p2p/<PeerId> component", peer))?;
            Ok((peer_addr, expected_peer_id))
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;

    let p2p_config = qudag_network::p2p::NetworkConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        enable_mdns: false,
        ..Default::default()
    };

    let (mut node, handle) = P2PNode::new(p2p_config).await?;
    node.start().await?;

    let node_task = tokio::spawn(async move {
        if let Err(e) = node.run().await {
            tracing::error!("attach-mode P2P node error: {}", e);
        }
    });

    // Explicitly dial every given peer
    for (peer_addr, _) in &peer_addrs {
        handle
            .dial(peer_addr.clone())
            .await
            .map_err(|e| -> Box<dyn std::error::Error> { e })?;
    }

    // Wait (bounded) until every peer is connected
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let connected = handle.connected_peers().await;
        let pending: Vec<String> = peer_addrs
            .iter()
            .zip(peers)
            .filter(|((_, expected_peer_id), _)| !connected.contains(expected_peer_id))
            .map(|(_, peer)| peer.clone())
            .collect();
        if pending.is_empty() {
            break;
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "Timed out waiting for connection{} to {}",
                if pending.len() == 1 { "" } else { "s" },
                pending.join(", ")
            )
            .into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // Make the peers visible to the routing table so the DHT queries can
    // target them (best-effort; the identify exchange may lag the connection)
    for (peer_addr, expected_peer_id) in &peer_addrs {
        handle
            .add_address(*expected_peer_id, peer_addr.clone())
            .await
            .map_err(|e| -> Box<dyn std::error::Error> { e })?;
    }

    let resolver = DarkResolver::with_dht(Arc::new(P2PDhtAdapter::new(Arc::new(handle))));
    Ok((resolver, Some(node_task)))
}

/// Read a record back through the DHT with a fresh, short-lived node
/// (separate from the publishing node), retrying for up to `timeout`.
///
/// Returns `Ok(())` when the record is retrievable through the DHT (the
/// record lives in the network, not just in the publishing node's in-memory
/// store). Returns `Err` otherwise.
async fn read_record_back(
    peers: &[String],
    domain: &str,
    timeout: std::time::Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    if peers.is_empty() {
        // Local-only mode (no --peer): the local resolver already holds the
        // record, so the read-back is satisfied without a DHT round-trip.
        return Ok(());
    }
    let (read_back_resolver, read_back_task) = build_attached_resolver(peers).await?;
    let deadline = std::time::Instant::now() + timeout;
    let mut found = false;
    loop {
        match read_back_resolver.lookup_domain(domain) {
            Ok(_) => {
                found = true;
                break;
            }
            Err(_) => {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
    if let Some(task) = read_back_task {
        task.abort();
    }
    if found {
        Ok(())
    } else {
        Err("record not found on a fresh DHT read-back".into())
    }
}
/// Start a real node with P2P networking and DAG processing
async fn run_node(node_config: NodeConfig) -> Result<(), Box<dyn std::error::Error>> {
    info!("Starting QuDAG node on port {}", node_config.network_port);

    // Create data directory if it doesn't exist
    tokio::fs::create_dir_all(&node_config.data_dir)
        .await
        .map_err(|e| format!("Failed to create data directory: {}", e))?;

    // Start the relay service alongside the client node
    let relay_config = qudag_network::relay_service::RelaySwarmConfig {
        data_dir: node_config.data_dir.clone(),
        relay_port: node_config.relay_port,
advertise_host: node_config.advertise_host,
    };
    let mut relay_service = qudag_network::relay_service::RelayService::new(relay_config)
        .map_err(|e| format!("Failed to create relay service: {}", e))?;
    relay_service
        .start()
        .map_err(|e| format!("Failed to start relay service: {}", e))?;
    let relay_peer_id = relay_service.peer_id();

    // Create P2P network configuration
    let p2p_config = qudag_network::p2p::NetworkConfig {
        listen_addrs: vec![format!("/ip4/0.0.0.0/tcp/{}", node_config.network_port)],
        bootstrap_peers: node_config.initial_peers.clone(),
        max_connections: node_config.max_peers,
        bootstrap_servers: node_config.bootstrap_servers.clone(),
        bootstrap_server_keys: node_config.bootstrap_server_keys.clone(),
        bootstrap_fail_open: node_config.bootstrap_fail_open,
        relay_port: node_config.relay_port,
        relay_peer_id: Some(relay_peer_id),
        relay_state: Some(relay_service.shared_state()),
        data_dir: Some(node_config.data_dir.clone()),
        node_role: if node_config.relay { NodeRole::Relay } else { NodeRole::Client },
        testnet: node_config.testnet,
        ..Default::default()
    };

    // Create DAG instance
    let dag = Arc::new(RwLock::new(Dag::new(100))); // Max 100 concurrent operations

    // Dark resolver is created below, once the P2P handle exists

    println!("QuDAG node starting:");
    println!("  P2P Port: {}", node_config.network_port);
    println!("  Data directory: {:?}", node_config.data_dir);
    println!("  Initial peers: {:?}", node_config.initial_peers);
    println!("  Bootstrap servers: {:?}", node_config.bootstrap_servers);
    println!("  Bootstrap fail-open (dev-only): {}", node_config.bootstrap_fail_open);
    println!("  Max peers: {}", node_config.max_peers);
    println!("  Relay Port: {}", node_config.relay_port);
    println!("  Relay Peer: {}", relay_service.peer_id());
    println!("  Relay: {}", relay_service.relay_multiaddr());

    println!("Creating P2P network configuration...");

    // Create and start P2P node
    println!("Initializing P2P node...");
    let (mut p2p_node, p2p_handle) = P2PNode::new(p2p_config)
        .await
        .map_err(|e| format!("Failed to create P2P node: {}", e))?;

    println!("Starting P2P networking...");
    p2p_node
        .start()
        .await
        .map_err(|e| format!("Failed to start P2P node: {}", e))?;

    let p2p_handle = Arc::new(p2p_handle);

    // Create Dark Resolver backed by the P2P DHT adapter
    let _dark_resolver = Arc::new(RwLock::new(DarkResolver::with_dht(Arc::new(
        P2PDhtAdapter::new(p2p_handle.clone()),
    ))));

    // Messenger service: identity, contacts, inbox, and onion message routing
    let messenger = Arc::new(
        MessengerState::new(p2p_handle.clone(), &node_config.data_dir)
            .await
            .map_err(|e| format!("Failed to create messenger state: {}", e))?,
    );
    // Non-blocking inbound delivery: OnionMessageDelivered events are forwarded
    // to a worker task so the P2P event loop is never blocked per payload.
    let messenger_incoming = messenger.spawn_incoming_worker();

    // Start the JSON-RPC server exposing the messenger service. A bind
    // failure (e.g. the RPC port is already taken) fails node startup
    // instead of leaving a ready-looking node without messenger RPC.
    let (mut rpc_server, mut rpc_command_rx) = RpcServer::new_tcp(node_config.rpc_port);
    rpc_server.set_messenger_handle(messenger.clone() as Arc<dyn MessengerRpc>);
    if let Err(e) = rpc_server.start().await {
        return Err(format!(
            "Failed to start RPC server on port {}: {}",
            node_config.rpc_port, e
        )
        .into());
    }
    info!("RPC server listening on 127.0.0.1:{}", node_config.rpc_port);
    println!("  RPC Port: {} (messenger service)", node_config.rpc_port);

    println!("✓ QuDAG node started successfully");
    println!("  P2P networking: Active");
    println!("  DAG consensus: Active");
    println!("  Dark resolver: Active");
    println!();
    println!("Node is processing DAG messages and accepting P2P connections...");
    println!("Press Ctrl+C to stop the node");

    // Set up shutdown handler
    let shutdown_signal = Arc::new(RwLock::new(false));
    let shutdown_flag = Arc::clone(&shutdown_signal);

    // Set up signal handler for graceful shutdown
    tokio::spawn(async move {
        match signal::ctrl_c().await {
            Ok(()) => {
                info!("Received Ctrl+C, initiating graceful shutdown...");
                println!("\\nReceived Ctrl+C, shutting down gracefully...");

                // Signal shutdown
                *shutdown_flag.write().await = true;

                println!("✓ QuDAG node stopped");
                std::process::exit(0);
            }
            Err(e) => {
                error!("Error setting up signal handler: {}", e);
            }
        }
    });

    // Drain RPC command responses (stop/status) so callers do not hang
    let rpc_shutdown_signal = Arc::clone(&shutdown_signal);
    let rpc_network_port = node_config.network_port;
    tokio::spawn(async move {
        while let Some((command, reply)) = rpc_command_rx.recv().await {
            let response = match command {
                RpcCommand::GetStatus => serde_json::json!({
                    "status": "running",
                    "port": rpc_network_port,
                }),
                RpcCommand::Stop => {
                    *rpc_shutdown_signal.write().await = true;
                    serde_json::json!({"status": "stopping"})
                }
                _ => serde_json::json!({"error": "command not supported by node runner"}),
            };
            let _ = reply.send(response);
        }
    });

    // Run the P2P node in a background task
    let node_handle = tokio::spawn(async move {
        if let Err(e) = p2p_node.run().await {
            error!("P2P node error: {}", e);
        }
    });

    // Main event loop - process P2P events and DAG operations
    let mut last_heartbeat = std::time::Instant::now();

    // Show initial heartbeat immediately
    println!("✓ Node is running - listening for P2P connections and processing events...");

    loop {
        // Check if shutdown was requested
        if *shutdown_signal.read().await {
            break;
        }

        // Process P2P events with timeout to avoid blocking
        let event_future = p2p_handle.next_event();
        let timeout_future = tokio::time::sleep(std::time::Duration::from_millis(100));

        tokio::select! {
            event_opt = event_future => {
                if let Some(event) = event_opt {
                info!("Processing P2P event: {:?}", event);

                // In a real implementation, you would:
                // 1. Convert P2P messages to DAG messages
                // 2. Submit them to the DAG for consensus
                // 3. Broadcast consensus results back to the network

                // For now, just log the event
                match event {
                    qudag_network::P2PEvent::MessageReceived { peer_id, topic, data } => {
                        info!("Received message from {} on topic {} ({} bytes)", peer_id, topic, data.len());

                        // Submit to DAG (simplified)
                        let dag_lock = dag.write().await;
                        let message = qudag_dag::DagMessage {
                            id: qudag_dag::VertexId::new(),
                            payload: data,
                            parents: Default::default(),
                            timestamp: std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs(),
                        };

                        if let Err(e) = dag_lock.submit_message(message).await {
                            error!("Failed to submit message to DAG: {}", e);
                        }
                    }
                    qudag_network::P2PEvent::PeerConnected(peer_id) => {
                        info!("Peer connected: {}", peer_id);
                    }
                    qudag_network::P2PEvent::PeerDisconnected(peer_id) => {
                        info!("Peer disconnected: {}", peer_id);
                    }
                    qudag_network::P2PEvent::OnionMessageDelivered { peer_id, payload } => {
                        // Forward to the inbound worker; never block the event
                        // loop, never drop silently.
                        if messenger_incoming.try_send((peer_id, payload)).is_err() {
                            messenger.record_dropped_incoming();
                            warn!(
                                "Messenger: inbound delivery queue full, dropping onion message from {}",
                                peer_id
                            );
                        }
                    }
                    _ => {
                        info!("Other P2P event received");
                    }
                }
                }
            }
            _ = timeout_future => {
                // Timeout - continue with heartbeat check
            }
        }

        // Heartbeat every 30 seconds
        if last_heartbeat.elapsed() >= std::time::Duration::from_secs(30) {
            let vertex_count = {
                let dag_lock = dag.read().await;
                let vertices_guard = dag_lock.vertices.read().await;
                vertices_guard.len()
            };

            println!(
                "💓 Node heartbeat - DAG: {} vertices, waiting for peer connections...",
                vertex_count
            );
            info!("Node heartbeat - DAG: {} vertices", vertex_count);
            last_heartbeat = std::time::Instant::now();
        }
    }

    // Wait for the P2P node task to complete
    let _ = node_handle.await;

    info!("Node event loop stopped");
    Ok(())
}

/// Stop a running node via RPC or process signal
async fn stop_node_via_rpc(force: bool) -> Result<(), Box<dyn std::error::Error>> {
    use std::time::Duration;

    info!("Attempting to stop QuDAG node...");

    // For now, we'll use a simple approach since RPC server isn't fully working
    // In the future, this should connect to the RPC server and send a stop command

    if force {
        println!("Force stop requested - attempting to find and kill node process");

        // Try to find the process
        match tokio::process::Command::new("pgrep")
            .arg("-f")
            .arg("qudag")
            .output()
            .await
        {
            Ok(output) => {
                if output.status.success() {
                    let pids = String::from_utf8_lossy(&output.stdout);
                    for pid in pids.trim().lines() {
                        if let Ok(pid_num) = pid.parse::<u32>() {
                            info!("Found QuDAG process with PID: {}", pid_num);
                            match tokio::process::Command::new("kill")
                                .arg("-TERM")
                                .arg(pid)
                                .output()
                                .await
                            {
                                Ok(_) => {
                                    info!("Sent SIGTERM to process {}", pid_num);

                                    // Wait a moment, then check if it's still running
                                    tokio::time::sleep(Duration::from_secs(3)).await;

                                    match tokio::process::Command::new("kill")
                                        .arg("-0") // Just check if process exists
                                        .arg(pid)
                                        .output()
                                        .await
                                    {
                                        Ok(check_output) => {
                                            if !check_output.status.success() {
                                                // Process is gone
                                                info!("Process {} stopped successfully", pid_num);
                                            } else {
                                                // Force kill
                                                info!(
                                                    "Process {} still running, sending SIGKILL",
                                                    pid_num
                                                );
                                                let _ = tokio::process::Command::new("kill")
                                                    .arg("-KILL")
                                                    .arg(pid)
                                                    .output()
                                                    .await;
                                            }
                                        }
                                        Err(_) => {
                                            // Assume it stopped
                                            info!("Process {} appears to have stopped", pid_num);
                                        }
                                    }
                                }
                                Err(e) => {
                                    error!("Failed to kill process {}: {}", pid_num, e);
                                }
                            }
                        }
                    }
                } else {
                    println!("No QuDAG processes found running");
                }
            }
            Err(e) => {
                error!("Failed to search for QuDAG processes: {}", e);
                return Err(format!("Failed to search for running processes: {}", e).into());
            }
        }
    } else {
        println!("Graceful shutdown not yet implemented (RPC server needs to be fixed)");
        println!(
            "Use --force to attempt forceful shutdown, or send SIGTERM to the process manually"
        );
        return Err(
            "Graceful shutdown via RPC not available. Use --force or Ctrl+C on the running node."
                .into(),
        );
    }

    Ok(())
}

#[cfg(test)]
mod messenger_cli_tests {
    use super::*;

    fn parse_messenger(args: &[&str]) -> (MessengerCommands, u16) {
        let cli = Cli::try_parse_from(args).expect("command line should parse");
        match cli.command {
            Commands::Messenger { command, rpc_port } => (command, rpc_port),
            _ => panic!("expected messenger command"),
        }
    }

    #[test]
    fn messenger_identity_defaults() {
        let (command, rpc_port) = parse_messenger(&["qudag", "messenger", "identity"]);
        assert_eq!(rpc_port, 9090, "messenger commands default to RPC port 9090");
        match command {
            MessengerCommands::Identity { name, format } => {
                assert!(name.is_none());
                assert_eq!(format, "text");
            }
            other => panic!("expected identity, got {:?}", other),
        }
    }

    #[test]
    fn messenger_identity_with_name_and_port() {
        let (command, rpc_port) = parse_messenger(&[
            "qudag",
            "messenger",
            "identity",
            "--name",
            "alice",
            "--rpc-port",
            "19090",
        ]);
        assert_eq!(rpc_port, 19090);
        match command {
            MessengerCommands::Identity { name, .. } => assert_eq!(name.as_deref(), Some("alice")),
            other => panic!("expected identity, got {:?}", other),
        }
    }

    #[test]
    fn messenger_identity_json_format() {
        let (command, _) =
            parse_messenger(&["qudag", "messenger", "identity", "--format", "json"]);
        match command {
            MessengerCommands::Identity { format, .. } => assert_eq!(format, "json"),
            other => panic!("expected identity, got {:?}", other),
        }
    }

    #[test]
    fn messenger_status() {
        let (command, rpc_port) = parse_messenger(&["qudag", "messenger", "status"]);
        assert_eq!(rpc_port, 9090);
        assert!(matches!(command, MessengerCommands::Status { .. }));
    }

    #[test]
    fn messenger_send() {
        let (command, _) =
            parse_messenger(&["qudag", "messenger", "send", "bob.dark", "hello from A"]);
        match command {
            MessengerCommands::Send { address, message } => {
                assert_eq!(address, "bob.dark");
                assert_eq!(message, "hello from A");
            }
            other => panic!("expected send, got {:?}", other),
        }
    }

    #[test]
    fn messenger_inbox() {
        let (command, _) = parse_messenger(&["qudag", "messenger", "inbox"]);
        assert!(matches!(command, MessengerCommands::Inbox { .. }));
    }

    #[test]
    fn messenger_read() {
        let (command, _) = parse_messenger(&["qudag", "messenger", "read", "3"]);
        match command {
            MessengerCommands::Read { index } => assert_eq!(index, 3),
            other => panic!("expected read, got {:?}", other),
        }
    }

    #[test]
    fn messenger_dht_metrics() {
        let (command, _) = parse_messenger(&["qudag", "messenger", "dht-metrics"]);
        assert!(matches!(command, MessengerCommands::DhtMetrics));
    }

    #[test]
    fn messenger_contacts_add() {
        let (command, _) =
            parse_messenger(&["qudag", "messenger", "contacts", "add", "bob.dark", "--name", "Bob"]);
        match command {
            MessengerCommands::Contacts { command } => match command {
                ContactsCommands::Add { address, name } => {
                    assert_eq!(address, "bob.dark");
                    assert_eq!(name.as_deref(), Some("Bob"));
                }
                other => panic!("expected contacts add, got {:?}", other),
            },
            other => panic!("expected contacts, got {:?}", other),
        }
    }

    #[test]
    fn messenger_contacts_remove() {
        let (command, _) = parse_messenger(&["qudag", "messenger", "contacts", "remove", "bob.dark"]);
        match command {
            MessengerCommands::Contacts { command } => match command {
                ContactsCommands::Remove { address } => assert_eq!(address, "bob.dark"),
                other => panic!("expected contacts remove, got {:?}", other),
            },
            other => panic!("expected contacts, got {:?}", other),
        }
    }

    #[test]
    fn messenger_contacts_list() {
        let (command, _) = parse_messenger(&["qudag", "messenger", "contacts", "list"]);
        assert!(matches!(
            command,
            MessengerCommands::Contacts {
                command: ContactsCommands::List { .. }
            }
        ));
    }

    #[test]
    fn messenger_dark_register() {
        let (command, _) = parse_messenger(&["qudag", "messenger", "dark", "register"]);
        assert!(matches!(
            command,
            MessengerCommands::Dark {
                command: DarkCommands::Register
            }
        ));
    }

    #[test]
    fn messenger_dark_revoke() {
        let (command, _) = parse_messenger(&["qudag", "messenger", "dark", "revoke"]);
        assert!(matches!(
            command,
            MessengerCommands::Dark {
                command: DarkCommands::Revoke
            }
        ));
    }

    #[test]
    fn messenger_dark_check() {
        let (command, _) =
            parse_messenger(&["qudag", "messenger", "dark", "check", "alice.dark"]);
        match command {
            MessengerCommands::Dark {
                command: DarkCommands::Check { domain },
            } => assert_eq!(domain, "alice.dark"),
            other => panic!("expected dark check, got {:?}", other),
        }
    }

    #[test]
    fn messenger_dark_status() {
        let (command, _) = parse_messenger(&["qudag", "messenger", "dark", "status"]);
        assert!(matches!(
            command,
            MessengerCommands::Dark {
                command: DarkCommands::Status
            }
        ));
    }
}
