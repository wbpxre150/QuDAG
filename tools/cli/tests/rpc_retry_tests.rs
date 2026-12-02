//! Stage 8 (P1-2): messenger RPC clients are single-attempt.
//!
//! A transport hiccup must not retry non-idempotent messenger calls (double
//! delivery of `send`, or a successful `dark register` reported as failed).
//! A counting TCP server that accepts and immediately drops each connection
//! makes the attempt count observable.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use qudag_cli::rpc::RpcClient;
use tokio::net::TcpListener;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messenger_client_is_single_attempt() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let server_connections = Arc::clone(&connections);
    let server = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            server_connections.fetch_add(1, Ordering::SeqCst);
            drop(socket); // force a transport failure
        }
    });

    // Single-attempt client (all messenger CLI clients): exactly one
    // connection, then the error surfaces.
    let client = RpcClient::new_tcp("127.0.0.1".to_string(), port).with_retry_attempts(1);
    assert!(client.messenger_status().await.is_err());
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    // A default client (3 attempts) retries: three more connections.
    let default_client = RpcClient::new_tcp("127.0.0.1".to_string(), port);
    assert!(default_client.messenger_status().await.is_err());
    assert_eq!(connections.load(Ordering::SeqCst), 4);

    server.abort();
}
