//! Keypair persistence under `--data-dir`.
//!
//! Two files are persisted (created on first start, mode 0600, written
//! atomically):
//! - `mldsa_signing.key` — the ML-DSA signing keypair (public 1952 B || secret 4032 B)
//! - `p2p_keypair.bin` — the libp2p `Keypair::to_protobuf_encoding()` bytes
//!
//! Both are read back through a `zeroize::Zeroizing` buffer so key material is
//! zeroized at the boundary.

use std::fs;
use std::path::{Path, PathBuf};

use qudag_crypto::ml_dsa::MlDsaKeyPair;
use zeroize::Zeroizing;

type KeyStoreResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const MLDSA_KEY_FILE: &str = "mldsa_signing.key";
const P2P_KEY_FILE: &str = "p2p_keypair.bin";

const MLDSA_PUBLIC_KEY_SIZE: usize = 1952;
const MLDSA_SECRET_KEY_SIZE: usize = 4032;

/// Load or create the ML-DSA signing keypair under `data_dir`.
pub fn load_or_create_signing_keypair(
    data_dir: &Path,
) -> KeyStoreResult<MlDsaKeyPair> {
    let path = data_dir.join(MLDSA_KEY_FILE);
    if path.exists() {
        let bytes = Zeroizing::new(fs::read(&path)?);
        let (public_key, secret_key) = split_mldsa_key(&bytes)?;
        let keypair = MlDsaKeyPair::from_bytes(public_key, secret_key)?;
        tracing::info!("Loaded ML-DSA signing keypair from {}", path.display());
        Ok(keypair)
    } else {
        fs::create_dir_all(data_dir)?;
        let mut rng = rand::thread_rng();
        let keypair = MlDsaKeyPair::generate(&mut rng)?;
        let mut bytes = Vec::with_capacity(MLDSA_PUBLIC_KEY_SIZE + MLDSA_SECRET_KEY_SIZE);
        bytes.extend_from_slice(keypair.public_key());
        bytes.extend_from_slice(keypair.secret_key());
        atomic_write_0600(&path, &bytes)?;
        tracing::info!("Generated ML-DSA signing keypair at {}", path.display());
        Ok(keypair)
    }
}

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

/// Absolute path of the ML-DSA signing key file under `data_dir`.
pub fn signing_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(MLDSA_KEY_FILE)
}

/// Absolute path of the libp2p keypair file under `data_dir`.
pub fn p2p_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(P2P_KEY_FILE)
}

fn split_mldsa_key(bytes: &[u8]) -> KeyStoreResult<(&[u8], &[u8])> {
    if bytes.len() != MLDSA_PUBLIC_KEY_SIZE + MLDSA_SECRET_KEY_SIZE {
        return Err(format!(
            "Invalid ML-DSA key file: expected {} bytes (public {} + secret {}), found {}",
            MLDSA_PUBLIC_KEY_SIZE + MLDSA_SECRET_KEY_SIZE,
            MLDSA_PUBLIC_KEY_SIZE,
            MLDSA_SECRET_KEY_SIZE,
            bytes.len()
        )
        .into());
    }
    Ok((
        &bytes[..MLDSA_PUBLIC_KEY_SIZE],
        &bytes[MLDSA_PUBLIC_KEY_SIZE..],
    ))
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
