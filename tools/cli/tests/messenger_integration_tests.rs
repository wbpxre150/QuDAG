//! Integration tests for the `qudag messenger` CLI command group.
//!
//! Follows the pattern of `rpc_integration_tests.rs`: start a real
//! [`RpcServer`] on a fixed port with a stubbed [`MessengerRpc`] handle
//! attached, then drive the CLI handlers (and the real binary) against it.
//!
//! Ports 18990/18991 are deliberately distinct from the existing RPC
//! integration tests (8900, 9996-9999).

use anyhow::Result;
use assert_cmd::Command;
use async_trait::async_trait;
use predicates::prelude::*;
use qudag_cli::CommandRouter;
use qudag_messenger::rpc::{
    DarkCheckResult, DhtMetrics, IdentityInfo, InboxEntry, MessengerRpc, MessengerRpcError,
    MessengerStatus, ReadResult, SendResult,
};
use qudag_messenger::{Contact, DarkStatus, MessengerError};
use qudag_protocol::rpc_server::RpcServer;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

fn stub_identity() -> IdentityInfo {
    IdentityInfo {
        dark_address: "alice.dark".to_string(),
        app_peer_id: "12D3KooStubPeerId".to_string(),
        signing_key_fingerprint: "00".repeat(16),
        kem_key_length: 1184,
        node_role: "client".to_string(),
    }
}

/// Stub messenger service for the CLI integration tests.
///
/// `read_message` always fails (empty inbox) and `send_message` fails for
/// `unknown.dark` (unresolvable domain), so the CLI's error paths are
/// exercised deterministically.
struct StubMessenger;

#[async_trait]
impl MessengerRpc for StubMessenger {
    async fn identity_info(
        &self,
        _name: Option<String>,
    ) -> Result<IdentityInfo, MessengerRpcError> {
        Ok(stub_identity())
    }

    async fn status(&self) -> Result<MessengerStatus, MessengerRpcError> {
        Ok(MessengerStatus {
            identity: Some(stub_identity()),
            connected_peers: vec!["12D3KooStubPeerId".to_string()],
            circuit_count: 1,
            node_role: "client".to_string(),
            dropped_incoming: 0,
        })
    }

    async fn send_message(
        &self,
        address: &str,
        _text: &str,
    ) -> Result<SendResult, MessengerRpcError> {
        if address == "unknown.dark" {
            return Err(MessengerRpcError::Other(format!(
                "resolve failed: domain '{}' not found",
                address
            )));
        }
        Ok(SendResult {
            message_id: "stub-message-id".to_string(),
            circuit_hops: vec!["12D3KooStubRelay".to_string(), "12D3KooStubBob".to_string()],
        })
    }

    async fn inbox(&self) -> Result<Vec<InboxEntry>, MessengerRpcError> {
        Ok(vec![])
    }

    async fn read_message(&self, index: usize) -> Result<ReadResult, MessengerRpcError> {
        Err(MessengerRpcError::Domain(MessengerError::MessageNotFound(index)))
    }

    async fn contacts_add(
        &self,
        address: &str,
        display_name: Option<String>,
    ) -> Result<Contact, MessengerRpcError> {
        Ok(Contact::new(
            address.to_string(),
            display_name.unwrap_or_default(),
            "12D3KooStubContact".to_string(),
            vec![0u8; 1952],
            vec![0u8; 1184],
            vec![],
        ))
    }

    async fn contacts_remove(&self, _address: &str) -> Result<(), MessengerRpcError> {
        Ok(())
    }

    async fn contacts_list(&self) -> Result<Vec<Contact>, MessengerRpcError> {
        Ok(vec![])
    }

    async fn dht_metrics(&self) -> DhtMetrics {
        DhtMetrics {
            domains_registered: 1,
            last_resolve_domain: Some("bob.dark".to_string()),
            last_resolve_found: Some(true),
            quorum: 2,
        }
    }

    async fn dark_register(&self) -> Result<DarkStatus, MessengerRpcError> {
        Ok(DarkStatus {
            domain: "alice.dark".to_string(),
            registered: true,
            expires_at: Some(9999999999),
            addresses: vec![],
            already: false,
        })
    }

    async fn dark_revoke(&self) -> Result<(), MessengerRpcError> {
        Ok(())
    }

    async fn dark_check(&self, domain: &str) -> Result<DarkCheckResult, MessengerRpcError> {
        Ok(DarkCheckResult {
            domain: domain.to_string(),
            found: domain != "unknown.dark",
            peer_id: Some("12D3KooStubPeerId".to_string()),
            signing_key_fingerprint: Some("00".repeat(16)),
            kem_key_length: Some(1184),
            expires_at: Some(9999999999),
        })
    }

    async fn dark_status(&self) -> Result<DarkStatus, MessengerRpcError> {
        Ok(DarkStatus {
            domain: "alice.dark".to_string(),
            registered: true,
            expires_at: Some(9999999999),
            addresses: vec![],
            already: false,
        })
    }
}

/// Start a real RPC server on `port` with the stub messenger handle wired in.
/// Returns the server (keep alive; dropping/shutting it down stops the
/// listener) and the background command-channel consumer.
async fn start_stub_messenger_server(
    port: u16,
) -> Result<(RpcServer, tokio::task::JoinHandle<()>)> {
    let (mut server, mut command_rx) = RpcServer::new_tcp(port);
    server.set_messenger_handle(Arc::new(StubMessenger));
    server.start().await?;

    let command_handle = tokio::spawn(async move {
        while let Some((_command, response_tx)) = command_rx.recv().await {
            let _ = response_tx.send(serde_json::json!({ "status": "ok" }));
        }
    });

    sleep(Duration::from_millis(100)).await;
    Ok((server, command_handle))
}

/// Handler-driven: `read 99` surfaces the out-of-range error and
/// `send unknown.dark` surfaces the resolve error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_messenger_handlers_surface_errors() -> Result<()> {
    let (mut server, command_handle) = start_stub_messenger_server(18990).await?;

    let router = CommandRouter::new();

    // `read 99` against the (empty) stub inbox.
    let result = router.handle_messenger_read(18990, 99).await;
    let err = result.expect_err("read 99 should fail");
    assert!(
        err.to_string().contains("not found at index 99"),
        "unexpected error: {}",
        err
    );

    // `send unknown.dark` must surface the resolve error.
    let result = router.handle_messenger_send(18990, "unknown.dark", "x").await;
    let err = result.expect_err("send unknown.dark should fail");
    assert!(
        err.to_string().contains("resolve failed"),
        "unexpected error: {}",
        err
    );

    // Success path: send to a known address reports the circuit hops.
    let result = router.handle_messenger_send(18990, "bob.dark", "hello").await;
    assert!(result.is_ok(), "{:?}", result.err());

    // Sanity: the identity handler renders the stub identity.
    let result = router.handle_messenger_identity(18990, None, "text").await;
    assert!(result.is_ok(), "{:?}", result.err());

    server.stop().await?;
    command_handle.abort();
    Ok(())
}

/// Binary-driven: the real `qudag` binary must print `✗` to stderr and
/// exit 1 for the same failing commands.
///
/// Multi-thread runtime: the stub server's listener task must stay alive
/// while `assert_cmd` blocks the test thread on the child process.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_messenger_binary_errors_exit_1() -> Result<()> {
    let (mut server, command_handle) = start_stub_messenger_server(18991).await?;

    // `read 99`: `✗` on stderr, exit code 1.
    Command::cargo_bin("qudag")
        .unwrap()
        .args(["messenger", "read", "99", "--rpc-port", "18991"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("✗"))
        .stderr(predicate::str::contains("not found at index 99"));

    // `send unknown.dark`: the resolve error on stderr, exit code 1.
    Command::cargo_bin("qudag")
        .unwrap()
        .args(["messenger", "send", "unknown.dark", "x", "--rpc-port", "18991"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("✗"))
        .stderr(predicate::str::contains("resolve failed"));

    server.stop().await?;
    command_handle.abort();
    Ok(())
}
