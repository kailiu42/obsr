//! Domain: `obsr-osc`.
//!
//! Owns the OBS API client, `oscrc` configuration, `.osc` working-copy storage,
//! and OIDC device authorization.
//!
//! RFC-0001 §§4, 15; OBSR-31.

pub mod api;
pub mod auth;
pub mod config;
pub mod store;
