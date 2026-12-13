//! Scaffold entry point for `qudag-tui`.
//!
//! Parses CLI arguments and prints a one-line placeholder to stderr; the
//! ratatui event loop lands in a later stage.

use clap::Parser;

/// Command-line arguments for the QuDAG terminal UI.
#[derive(Parser)]
struct Args {
    /// Host of the node's loopback RPC socket.
    #[arg(long, default_value = "127.0.0.1")]
    rpc_host: String,

    /// Port of the node's RPC socket.
    #[arg(long, default_value_t = 9090)]
    rpc_port: u16,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    eprintln!(
        "qudag-tui scaffold: RPC target {}:{}",
        args.rpc_host, args.rpc_port
    );
}
