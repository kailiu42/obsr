//! Domain: `obsr-data-db`.
//!
//! Owns shared domain types, OBS XML DTOs, and the versioned outbox event catalog.
//!
//! RFC-0001 §4; OBSR-3.

pub mod egress;
pub mod events;
pub mod scc;
pub mod scm;
pub mod search;
pub mod service;
pub mod types;
pub mod xml;
pub mod yocto;
