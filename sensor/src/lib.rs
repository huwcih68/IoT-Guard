//! Mutual TLS and a bounded, metadata-only telemetry protocol shared by both peers.
#![forbid(unsafe_code)]

mod tls;
mod wire;

pub use tls::*;
pub use wire::*;
