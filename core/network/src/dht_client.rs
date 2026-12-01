//! DHT client adapter over the P2P swarm.
//!
//! [`P2PDhtAdapter`] bridges the synchronous [`DhtClient`] trait to the
//! async [`P2PHandle`] DHT commands by driving the current multi-threaded
//! tokio runtime to completion inside `block_in_place`.

use std::sync::Arc;
use std::time::Duration;

use tracing::{debug, warn};

use crate::dark_resolver::{DarkResolverError, DhtClient};
use crate::p2p::P2PHandle;

/// DHT adapter that bridges the synchronous [`DhtClient`] trait to a [`P2PHandle`].
pub struct P2PDhtAdapter {
    p2p_handle: Arc<P2PHandle>,
}

impl P2PDhtAdapter {
    /// Create a new DHT adapter with the given P2P handle
    pub fn new(p2p_handle: Arc<P2PHandle>) -> Self {
        Self { p2p_handle }
    }
}


/// `block_in_place` panics on a current-thread runtime, so detect the flavour
/// and return a proper error instead of taking the process down.
fn require_multi_thread_runtime() -> Result<(), DarkResolverError> {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => Ok(()),
        Ok(_) => Err(DarkResolverError::DhtError(
            "P2PDhtAdapter requires a multi-thread tokio runtime (current-thread runtime cannot block_in_place)".to_string(),
        )),
        Err(_) => Err(DarkResolverError::DhtError(
            "P2PDhtAdapter requires an entered tokio runtime".to_string(),
        )),
    }
}

impl DhtClient for P2PDhtAdapter {
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), DarkResolverError> {
        require_multi_thread_runtime()?;
        // Use the tokio runtime to execute the async operation in a sync context
        let handle = self.p2p_handle.clone();
        let key = key.to_vec();
        let value = value.to_vec();

        tokio::task::block_in_place(move || {
            tokio::runtime::Handle::current().block_on(async move {
                handle.dht_put(key, value).await.map_err(|e| {
                    warn!("DHT put failed: {}", e);
                    DarkResolverError::DhtError(format!("DHT put failed: {}", e))
                })
            })
        })
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, DarkResolverError> {
        require_multi_thread_runtime()?;
        // Use the tokio runtime to execute the async operation in a sync context
        let handle = self.p2p_handle.clone();
        let key = key.to_vec();

        tokio::task::block_in_place(move || {
            tokio::runtime::Handle::current().block_on(async move {
                handle.dht_get(key).await.map_err(|e| {
                    debug!("DHT get failed: {}", e);
                    DarkResolverError::DhtError(format!("DHT get failed: {}", e))
                })
            })
        })
    }

    fn get_remote(&self, key: &[u8]) -> Result<Option<Vec<u8>>, DarkResolverError> {
        require_multi_thread_runtime()?;
        let handle = self.p2p_handle.clone();
        let key = key.to_vec();

        tokio::task::block_in_place(move || {
            tokio::runtime::Handle::current().block_on(async move {
                match tokio::time::timeout(
                    Duration::from_secs(10),
                    handle.dht_get_remote(key),
                )
                .await
                {
                    Ok(res) => res.map_err(|e| {
                        warn!("remote DHT get failed: {}", e);
                        DarkResolverError::DhtError(format!("DHT get failed: {}", e))
                    }),
                    Err(_) => Err(DarkResolverError::DhtError(
                        "remote DHT read-back timed out".to_string(),
                    )),
                }
            })
        })
    }

    fn remove(&self, key: &[u8]) -> Result<(), DarkResolverError> {
        require_multi_thread_runtime()?;
        // Use the tokio runtime to execute the async operation in a sync context
        let handle = self.p2p_handle.clone();
        let key = key.to_vec();

        tokio::task::block_in_place(move || {
            tokio::runtime::Handle::current().block_on(async move {
                handle.dht_remove(key).await.map_err(|e| {
                    warn!("DHT remove failed: {}", e);
                    DarkResolverError::DhtError(format!("DHT remove failed: {}", e))
                })
            })
        })
    }
}
