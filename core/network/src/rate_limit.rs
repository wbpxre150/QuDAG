//! Per-peer inbound-record rate limiting.
//!
//! A token bucket per peer bounds the inbound `PutRecord` flood a single
//! peer can push at us: once the bucket is exhausted the peer is throttled
//! (its records are not worth keeping against the store). The store itself
//! is also protected by `reject_unknown_types`, but the limiter adds fairness
//! and an observable signal when a peer floods.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use libp2p::PeerId;

/// A single peer's bucket.
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

/// Per-peer inbound PutRecord token-bucket limiter.
///
/// Default budget: `max_puts_per_minute` puts per minute per peer (default
/// 30). Buckets are lazily created and lazily refilled on each check, and
/// expired buckets are pruned opportunistically so a long-lived node does
/// not grow the map without bound.
pub struct PerPeerPutRateLimiter {
    /// Capacity (and per-minute refill) in puts.
    capacity: u32,
    /// Per-peer buckets.
    buckets: HashMap<PeerId, TokenBucket>,
    /// How often buckets are pruned (checked on each `allow` call).
    prune_every: u32,
    /// Counter of `allow` calls since the last prune sweep.
    checks_since_prune: u32,
    /// Total number of `allow` calls denied across all peers.
    denied: AtomicU64,
}

impl PerPeerPutRateLimiter {
    /// Create a limiter allowing `max_puts_per_minute` puts per minute per peer.
    pub fn new(max_puts_per_minute: u32) -> Self {
        Self {
            capacity: max_puts_per_minute.max(1),
            buckets: HashMap::new(),
            prune_every: 256,
            checks_since_prune: 0,
            denied: AtomicU64::new(0),
        }
    }

    /// Check (and consume) a put for `peer`. Returns `true` when the peer is
    /// within budget (the put is allowed), `false` when the peer is over
    /// budget (throttled).
    pub fn allow(&mut self, peer: &PeerId) -> bool {
        let capacity = self.capacity as f64;
        let refill_per_sec = capacity / 60.0;

        let bucket = self.buckets.entry(*peer).or_insert(TokenBucket {
            tokens: capacity,
            last_refill: Instant::now(),
        });

        // Refill based on elapsed time.
        let elapsed = bucket.last_refill.elapsed().as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * refill_per_sec).min(capacity);
        bucket.last_refill = Instant::now();

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            self.maybe_prune();
            true
        } else {
            self.denied.fetch_add(1, Ordering::Relaxed);
            self.maybe_prune();
            false
        }
    }

    /// Drop buckets that have been idle far longer than the window, so a
    /// long-lived node does not retain stale peer state.
    fn maybe_prune(&mut self) {
        self.checks_since_prune += 1;
        if self.checks_since_prune < self.prune_every {
            return;
        }
        self.checks_since_prune = 0;
        let idle_threshold = Duration::from_secs(120);
        self.buckets
            .retain(|_peer, bucket| bucket.last_refill.elapsed() < idle_threshold);
    }

    /// Current number of tracked peers (test/debug aid).
    pub fn tracked_peers(&self) -> usize {
        self.buckets.len()
    }

    /// Total number of puts denied across all peers (test/debug aid).
    pub fn denied_count(&self) -> u64 {
        self.denied.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_throttles_after_capacity() {
        let mut limiter = PerPeerPutRateLimiter::new(4);
        let peer = PeerId::random();
        for _ in 0..4 {
            assert!(limiter.allow(&peer));
        }
        assert!(!limiter.allow(&peer));
    }

    #[test]
    fn different_peers_have_separate_buckets() {
        let mut limiter = PerPeerPutRateLimiter::new(2);
        let peer_a = PeerId::random();
        let peer_b = PeerId::random();
        assert!(limiter.allow(&peer_a));
        assert!(limiter.allow(&peer_a));
        assert!(!limiter.allow(&peer_a));
        assert!(limiter.allow(&peer_b));
    }
}
