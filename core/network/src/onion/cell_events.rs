//! Cell event system for asynchronous cell reception

use super::cells::{Cell, CellCommand};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tokio::time::{timeout, Duration};
use tracing::{debug, warn};

/// Cell event that can be waited on
#[derive(Debug, Clone)]
pub struct CellEvent {
    /// The received cell
    pub cell: Cell,
    /// Timestamp when received
    pub received_at: std::time::Instant,
}

/// Key for identifying expected cells
#[derive(Debug, Clone, Hash, Eq, PartialEq)]
pub struct CellExpectation {
    /// Circuit ID
    pub circuit_id: u32,
    /// Expected command type
    pub command: CellCommand,
}

/// Cell reception manager
#[derive(Debug)]
pub struct CellReceptionManager {
    /// Pending cell receivers indexed by (circuit_id, command)
    pending: Arc<RwLock<HashMap<CellExpectation, Vec<mpsc::Sender<CellEvent>>>>>,
    /// Timeout for cell reception
    default_timeout: Duration,
}

impl CellReceptionManager {
    /// Create a new cell reception manager
    pub fn new() -> Self {
        Self {
            pending: Arc::new(RwLock::new(HashMap::new())),
            default_timeout: Duration::from_secs(10), // 10 second timeout
        }
    }

    /// Create with custom timeout
    pub fn with_timeout(default_timeout: Duration) -> Self {
        Self {
            pending: Arc::new(RwLock::new(HashMap::new())),
            default_timeout,
        }
    }

    /// Wait for a specific cell (circuit_id + command)
    pub async fn wait_for_cell(
        &self,
        circuit_id: u32,
        expected_command: CellCommand,
    ) -> Result<Cell, CellReceptionError> {
        self.wait_for_cell_timeout(circuit_id, expected_command, self.default_timeout)
            .await
    }

    /// Wait for a specific cell with custom timeout
    pub async fn wait_for_cell_timeout(
        &self,
        circuit_id: u32,
        expected_command: CellCommand,
        timeout_duration: Duration,
    ) -> Result<Cell, CellReceptionError> {
        debug!(
            "Waiting for cell: circuit_id={}, command={:?}",
            circuit_id, expected_command
        );

        let (tx, mut rx) = mpsc::channel::<CellEvent>(1);

        // Register this receiver
        {
            let expectation = CellExpectation {
                circuit_id,
                command: expected_command,
            };

            let mut pending = self.pending.write().await;
            pending.entry(expectation).or_insert_with(Vec::new).push(tx);
        }

        // Wait for cell with timeout
        match timeout(timeout_duration, rx.recv()).await {
            Ok(Some(event)) => {
                debug!(
                    "Received expected cell: circuit_id={}, command={:?}",
                    circuit_id, expected_command
                );
                Ok(event.cell)
            }
            Ok(None) => {
                warn!(
                    "Cell channel closed: circuit_id={}, command={:?}",
                    circuit_id, expected_command
                );
                Err(CellReceptionError::ChannelClosed)
            }
            Err(_) => {
                warn!(
                    "Cell reception timeout: circuit_id={}, command={:?}",
                    circuit_id, expected_command
                );
                // Clean up pending receiver
                self.remove_pending(circuit_id, expected_command).await;
                Err(CellReceptionError::Timeout)
            }
        }
    }

    /// Notify waiting receivers of an incoming cell
    pub async fn notify_cell_received(&self, cell: Cell) {
        let expectation = CellExpectation {
            circuit_id: cell.circuit_id,
            command: cell.command,
        };

        debug!(
            "Notifying cell received: circuit_id={}, command={:?}",
            cell.circuit_id, cell.command
        );

        let receivers = {
            let mut pending = self.pending.write().await;
            pending.remove(&expectation).unwrap_or_default()
        };

        if receivers.is_empty() {
            warn!(
                "No receivers waiting for cell: circuit_id={}, command={:?}",
                cell.circuit_id, cell.command
            );
            return;
        }

        let event = CellEvent {
            cell: cell.clone(),
            received_at: std::time::Instant::now(),
        };

        // Notify all waiting receivers (usually just one)
        for tx in receivers {
            if let Err(e) = tx.send(event.clone()).await {
                warn!("Failed to send cell event: {}", e);
            }
        }
    }

    /// Remove a pending receiver (called on timeout or cancellation)
    async fn remove_pending(&self, circuit_id: u32, command: CellCommand) {
        let expectation = CellExpectation {
            circuit_id,
            command,
        };

        let mut pending = self.pending.write().await;
        pending.remove(&expectation);
    }

    /// Get statistics
    pub async fn get_stats(&self) -> CellReceptionStats {
        let pending = self.pending.read().await;
        CellReceptionStats {
            pending_receivers: pending.len(),
            total_expectations: pending.values().map(|v| v.len()).sum(),
        }
    }
}

impl Default for CellReceptionManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Cell reception error
#[derive(Debug, thiserror::Error)]
pub enum CellReceptionError {
    #[error("Cell reception timeout")]
    Timeout,

    #[error("Cell reception channel closed")]
    ChannelClosed,
}

/// Statistics for cell reception
#[derive(Debug, Clone)]
pub struct CellReceptionStats {
    /// Number of distinct expectations (circuit_id + command pairs)
    pub pending_receivers: usize,
    /// Total number of receivers waiting
    pub total_expectations: usize,
}
