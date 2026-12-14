//! Keypair persistence under `--data-dir`.
//!
//! One file is persisted (created on first start, mode 0600, written
//! atomically):
//! - `p2p_keypair.bin` — the libp2p `Keypair::to_protobuf_encoding()` bytes
//!
//! It is read back through a `zeroize::Zeroizing` buffer so key material is
//! zeroized at the boundary.

use std::fs;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

type KeyStoreResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const P2P_KEY_FILE: &str = "p2p_keypair.bin";

/// Load or create the libp2p keypair under `data_dir`.
pub fn load_or_create_p2p_keypair(
    data_dir: &Path,
) -> KeyStoreResult<libp2p::identity::Keypair> {
    let path = data_dir.join(P2P_KEY_FILE);
    if path.exists() {
        let bytes = Zeroizing::new(fs::read(&path)?);
        let keypair = libp2p::identity::Keypair::from_protobuf_encoding(&bytes)?;
        tracing::info!("Loaded libp2p keypair from {}", path.display());
        Ok(keypair)
    } else {
        fs::create_dir_all(data_dir)?;
        let keypair = libp2p::identity::Keypair::generate_ed25519();
        let bytes = keypair.to_protobuf_encoding()?;
        atomic_write_0600(&path, &bytes)?;
        tracing::info!("Generated libp2p keypair at {}", path.display());
        Ok(keypair)
    }
}

/// Absolute path of the libp2p keypair file under `data_dir`.
pub fn p2p_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(P2P_KEY_FILE)
}

/// Write `bytes` to `path` atomically (temp file + rename) with mode 0600.
fn atomic_write_0600(path: &Path, bytes: &[u8]) -> KeyStoreResult<()> {
    let tmp = path.with_file_name(format!(
        "{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("key"),
        std::process::id()
    ));

    fs::write(&tmp, bytes)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }

    fs::rename(&tmp, path)?;
    Ok(())
}