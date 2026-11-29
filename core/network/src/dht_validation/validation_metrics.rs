//! Validation metrics for DHT record validation.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

/// Metrics for DHT validation operations
#[derive(Debug)]
pub struct ValidationMetrics {
    /// Total records validated (attempted puts)
    pub total_validations: AtomicU64,
    /// Successfully validated and stored records
    pub successful_validations: AtomicU64,
    /// Failed validations
    pub failed_validations: AtomicU64,
    /// Validations by error category
    errors_by_category: RwLock<HashMap<String, u64>>,
    /// Dark domain records validated
    pub dark_domain_records: AtomicU64,
    /// PeerId index records validated
    pub peer_id_index_records: AtomicU64,
    /// Removal tombstones validated
    pub tombstone_records: AtomicU64,
    /// Other/unknown records
    pub other_records: AtomicU64,
    /// Signature verification failures
    pub signature_failures: AtomicU64,
    /// Ownership conflicts detected
    pub ownership_conflicts: AtomicU64,
    /// PeerId conflicts detected
    pub peer_id_conflicts: AtomicU64,
    /// Expired records rejected
    pub expired_records: AtomicU64,
    /// Total validation time (microseconds)
    pub total_validation_time_us: AtomicU64,
}

impl Default for ValidationMetrics {
    fn default() -> Self {
        Self {
            total_validations: AtomicU64::new(0),
            successful_validations: AtomicU64::new(0),
            failed_validations: AtomicU64::new(0),
            errors_by_category: RwLock::new(HashMap::new()),
            dark_domain_records: AtomicU64::new(0),
            peer_id_index_records: AtomicU64::new(0),
            tombstone_records: AtomicU64::new(0),
            other_records: AtomicU64::new(0),
            signature_failures: AtomicU64::new(0),
            ownership_conflicts: AtomicU64::new(0),
            peer_id_conflicts: AtomicU64::new(0),
            expired_records: AtomicU64::new(0),
            total_validation_time_us: AtomicU64::new(0),
        }
    }
}

impl ValidationMetrics {
    /// Record a validation attempt
    pub fn record_validation(&self) {
        self.total_validations.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a successful validation
    pub fn record_success(&self) {
        self.successful_validations.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a failed validation
    pub fn record_failure(&self, category: &str) {
        self.failed_validations.fetch_add(1, Ordering::Relaxed);

        let mut errors = self.errors_by_category.write().unwrap();
        *errors.entry(category.to_string()).or_insert(0) += 1;
    }

    /// Record validation time
    pub fn record_validation_time(&self, microseconds: u64) {
        self.total_validation_time_us
            .fetch_add(microseconds, Ordering::Relaxed);
    }

    /// Get average validation time in microseconds
    pub fn average_validation_time_us(&self) -> u64 {
        let total = self.total_validations.load(Ordering::Relaxed);
        if total == 0 {
            return 0;
        }
        let time = self.total_validation_time_us.load(Ordering::Relaxed);
        time / total
    }

    /// Get success rate as percentage
    pub fn success_rate(&self) -> f64 {
        let total = self.total_validations.load(Ordering::Relaxed) as f64;
        if total == 0.0 {
            return 100.0;
        }
        let successful = self.successful_validations.load(Ordering::Relaxed) as f64;
        (successful / total) * 100.0
    }

    /// Get errors by category snapshot
    pub fn errors_by_category(&self) -> HashMap<String, u64> {
        self.errors_by_category.read().unwrap().clone()
    }
}
