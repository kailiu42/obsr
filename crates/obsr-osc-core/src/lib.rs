//! Domain: `obsr-osc`.
//!
//! Owns the OBS API client, `oscrc` configuration, `.osc` working-copy storage,
//! and OIDC device authorization.
//!
//! RFC-0001 §§4, 15; OBSR-31 and OBSR-32.

pub mod api;
pub mod auth;
pub mod config;
pub mod diff;
pub mod local_build;
pub mod remote;
pub mod roles;
pub mod store;
#[cfg(feature = "test-support")]
pub mod testing;
pub mod util;
pub mod wc;
