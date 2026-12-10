//! Domain: `obsr-backend-core`.
//!
//! Owns raw libsolv bindings and is the only crate permitted to use unsafe Rust.
//! The safe solver interface belongs to `obsr-solv`.
//!
//! RFC-0001 §§4, 7; OBSR-16.
