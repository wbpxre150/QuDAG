#![deny(unsafe_code)]
#![allow(missing_docs)]

//! Terminal UI for the QuDAG node messenger.
//!
//! `qudag-tui` is a ratatui + crossterm application that speaks the node's
//! loopback JSON-RPC socket directly (raw TCP with a u32 big-endian length
//! prefix and JSON bodies), exposing identity, contacts, send, inbox, and
//! read panes plus read-only messenger status views.

pub mod app;
pub mod dto;
pub mod dump;
pub mod rpc;
pub mod ui;
