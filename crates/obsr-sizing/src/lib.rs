//! Deterministic adaptive resource sizing for OBSR build attempts (RFC-0004).
//!
//! Callers supply telemetry, effective policy, capacity and the job's context.
//! This crate does not collect telemetry, apply admission rules, or mutate jobs.

mod bounds;
mod classify;
mod fit;
mod jobs;
pub mod packing;
mod params;
mod price;
mod retry;
pub mod sim;

pub use classify::{ClassifyInput, classify};
pub use fit::{MODEL_VERSION, fit, fit_with_params};
pub use jobs::expected_duration;
pub use packing::packing_score;
pub use params::{InvalidSizingParam, SizingParams};
pub use price::{
    BindingCondition, ClusterLoad, ColdStart, Prediction, PriceInput, PricedGrant, price,
};
pub use retry::{RetryDimensions, RetryGrant, RetryInput, RetryStop, retry};
