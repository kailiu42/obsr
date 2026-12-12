//! Property tests for `obsr-buildrecipe` (RFC-0002 §4.2).
//!
//! CI runs these with a fixed `PROPTEST_RNG_SEED`; the nightly job raises
//! `PROPTEST_CASES`. Expensive properties scale their case count down with
//! `strategies::scaled_config` so they keep following `PROPTEST_CASES`.

#[path = "../strategies/mod.rs"]
mod strategies;

mod apk;
mod arch;
mod deb;
mod deps;
mod expand;
mod expr;
mod macros;
mod preprocess;
mod prjconf;
mod spec;
mod version;
