//! Reusable proptest strategies and renderers for `obsr-buildrecipe`.
//!
//! Shared with the generative differential tests against `Build.pm`, so each
//! generator produces input that both implementations accept, together with
//! a renderer where the property needs one.
#![allow(
    dead_code,
    reason = "each test target uses a different subset of the strategies"
)]

pub mod apk;
pub mod arch;
pub mod deb;
pub mod expand;
pub mod expr;
pub mod macros;
pub mod preprocess;
pub mod prjconf;
pub mod rich;
pub mod shell;
pub mod spec;
pub mod version;

use proptest::prelude::*;

/// Scales the configured case count down for an expensive property.
///
/// The result still follows `PROPTEST_CASES`, unlike `with_cases`.
pub fn scaled_config(divisor: u32) -> ProptestConfig {
    let config = ProptestConfig::default();
    ProptestConfig {
        cases: config.cases.div_ceil(divisor),
        ..config
    }
}

/// A short lowercase identifier, as used for package and macro names.
pub fn name() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9_]{0,6}"
}

/// A package-like token: no whitespace, `%`, `#`, `!` or relation bytes.
pub fn token() -> impl Strategy<Value = String> {
    "[a-z0-9][a-z0-9._+-]{0,7}"
}

/// Bytes from `alphabet`, mixed with arbitrary bytes, up to `max` long.
pub fn bytes_from(alphabet: &'static [u8], max: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(
        prop_oneof![4 => prop::sample::select(alphabet), 1 => any::<u8>()],
        0..=max,
    )
}
