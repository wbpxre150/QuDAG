//! ML-DSA-signed, fail-closed HTTP bootstrap service for QuDAG.
//!
//! The crate is split into a small library (config, signing, health
//! registry, key persistence, HTTP server) and a thin binary that wires the
//! pieces into a running service.

pub mod config;
pub mod signing;
pub mod health_registry;
pub mod key_store;
pub mod dht_manager;
pub mod connection_keeper;
pub mod server;
