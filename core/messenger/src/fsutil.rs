//! Atomic 0600 file persistence shared by the messenger stores.
//!
//! The tmp-file scheme is copied from
//! `core/network/src/relay_service.rs::load_or_create_keypair`: write a
//! `.{name}.tmp.<pid>.<counter>` sibling with `create_new(true)` and mode
//! 0600, `write_all` + `sync_all`, then publish. A crashed write leaves only
//! the tmp file behind — never a half-written final path.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Per-process counter for unique tmp filenames, so concurrent writes in one
/// process never collide on a tmp name.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Create a uniquely named 0600 tmp file in `dir` for `file_name`.
fn create_tmp(dir: &Path, file_name: &str) -> io::Result<(PathBuf, fs::File)> {
    let tmp = dir.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let open = || {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
    };
    let file = match open() {
        Ok(f) => f,
        // Same-name stale tmp (only possible via pid reuse): remove it and
        // retry the create exactly once.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
            open()?
        }
        Err(e) => return Err(e),
    };
    Ok((tmp, file))
}

/// Flush a directory entry to disk.
fn fsync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir).and_then(|d| d.sync_all())
}

/// Atomically create `dir/file_name` (create-only) with mode 0600.
///
/// Publishes the tmp file with `hard_link`, so exactly one concurrent writer
/// wins. Returns `true` if this call created the file, `false` if a
/// concurrent writer won and its contents should be adopted.
pub(crate) fn atomic_create(dir: &Path, file_name: &str, bytes: &[u8]) -> io::Result<bool> {
    let path = dir.join(file_name);
    let (tmp, mut file) = create_tmp(dir, file_name)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    match fs::hard_link(&tmp, &path) {
        Ok(()) => {
            // We are the single winner: drop our tmp (the final path is the
            // link that remains) and flush the directory entry so it is durable.
            let _ = fs::remove_file(&tmp);
            fsync_dir(dir)?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            // A concurrent first-write already won: drop our tmp; the caller
            // adopts the winner's file.
            let _ = fs::remove_file(&tmp);
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Atomically replace `dir/file_name` (update) with mode 0600.
///
/// Same tmp creation as [`atomic_create`], then an atomic `rename` over the
/// existing path: a crash before the rename keeps the old file intact, after
/// it the new file is complete. The renamed file keeps the tmp's 0600 mode.
pub(crate) fn atomic_replace(dir: &Path, file_name: &str, bytes: &[u8]) -> io::Result<()> {
    let path = dir.join(file_name);
    let (tmp, mut file) = create_tmp(dir, file_name)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, &path)?;
    fsync_dir(dir)
}
