//! Stage 7 tests: the node's own P2P identity is persisted with the relay
//! keypair's discipline.
//!
//! - `test_node_keypair_persisted_across_starts` — two `P2PNode::new` calls
//!   against one temp data dir report the same local PeerId;
//!   `node_keypair.bin` is mode 0600 and its inode/size/mtime are untouched
//!   by the second start (adopt-the-winner must not rewrite).
//! - `test_corrupt_node_keypair_rejected` — a zero-length `node_keypair.bin`
//!   is a hard startup error, never a silent identity regeneration.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

use qudag_network::p2p::{NetworkConfig, P2PNode};
use qudag_network::relay_service::node_keypair_path;

/// Copy of the `unique_temp_dir` helper in relay_service_tests.rs (there is
/// no shared test-util crate and no tempfile dev-dependency).
fn unique_temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qudag-node-identity-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config_with_data_dir(dir: &std::path::Path) -> NetworkConfig {
    NetworkConfig {
        data_dir: Some(dir.to_path_buf()),
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        enable_mdns: false,
        ..Default::default()
    }
}

/// Build a node against `config`, serve `local_peer_id()` from the run loop,
/// then tear the run task down (dropping the node).
async fn build_and_read_peer_id(config: NetworkConfig) -> libp2p::PeerId {
    let (mut node, handle) = P2PNode::new(config).await.unwrap();
    node.start().await.unwrap();
    let run = tokio::spawn(async move {
        let _ = node.run().await;
    });
    let peer_id = tokio::time::timeout(std::time::Duration::from_secs(10), handle.local_peer_id())
        .await
        .expect("local_peer_id timed out");
    run.abort();
    peer_id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_node_keypair_persisted_across_starts() {
    let dir = unique_temp_dir();
    let keypair_file = node_keypair_path(&dir);

    let peer_a = build_and_read_peer_id(config_with_data_dir(&dir)).await;

    let meta_a = std::fs::metadata(&keypair_file).unwrap();
    let ino_a = meta_a.ino();
    let size_a = meta_a.len();
    let mtime_a = meta_a.mtime();

    // Second construction against the same data dir: must adopt the winner's
    // keypair, not rewrite the file.
    let peer_b = build_and_read_peer_id(config_with_data_dir(&dir)).await;

    assert_eq!(
        peer_a, peer_b,
        "node PeerId changed across restarts — keypair was not persisted"
    );

    let meta_b = std::fs::metadata(&keypair_file).unwrap();
    let mode = meta_b.permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "node_keypair.bin has mode {:o}, expected 600",
        mode
    );
    assert_eq!(
        meta_b.ino(),
        ino_a,
        "inode changed — the second start rewrote node_keypair.bin"
    );
    assert_eq!(
        meta_b.len(),
        size_a,
        "size changed — the second start rewrote node_keypair.bin"
    );
    assert_eq!(
        meta_b.mtime(),
        mtime_a,
        "mtime changed — the second start rewrote node_keypair.bin"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_corrupt_node_keypair_rejected() {
    let dir = unique_temp_dir();
    std::fs::write(node_keypair_path(&dir), b"").unwrap();

    let err = match P2PNode::new(config_with_data_dir(&dir)).await {
        Ok(_) => panic!("expected corrupt node keypair error, got Ok"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("corrupt node keypair at "),
        "expected corrupt node keypair error, got: {}",
        err
    );

    let _ = std::fs::remove_dir_all(&dir);
}
