//! Domain: `obsr-api`.
//!
//! Owns the OBS-compatible XML API, `/ui-api/v1` JSON API, authentication and
//! authorization, request and review workflows, background tasks, and SSE.
//!
//! RFC-0001 §§4, 12–13; OBSR-11 and OBSR-24 through OBSR-28.

mod aead;
mod app;
mod architecture_readiness;
pub mod auth;
pub mod authz;
pub mod build;
mod client_ip;
mod cmd;
pub mod component;
mod components;
mod error;
mod handoffs;
mod mcp;
mod middleware;
mod routes;
mod scc_capabilities;
mod signing;
mod source;
mod trigger;
mod ui;
mod xml;

pub use app::{Api, SccPolicyCapabilities};
pub use build::{
    BuildCommands, BuildInfoError, BuildInfoReads, BuildReads, PublishedReads,
    RepositoryUploadError, RepositoryUploads, WorkerStatusReads,
};
pub use mcp::McpListener;
pub use signing::{ProjectKeys, ReadOnlyKeys};
pub use ui::{openapi::ui_openapi, sse::SseOptions};
